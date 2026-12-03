//! `ScopedClient`: the ONLY way VulnPilot sends an HTTP request.
//!
//! Every request (and every redirect hop) passes through [`ScopedClient::send`], which:
//! 1. honors the stop flag,
//! 2. refuses any URL not authorized by the loaded scope (and logs it),
//! 3. enforces the method policy (GET/HEAD/OPTIONS; POST only with an [`ActiveCap`] + host opt-in,
//!    never to auth/admin paths; everything else never),
//! 4. applies the global token-bucket limiter and the per-host concurrency cap,
//! 5. writes the audit line.
//!
//! Redirects are followed manually (reqwest's own following is disabled) so each hop is re-checked.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, Url};
use tokio::sync::Semaphore;

use crate::audit::AuditLog;
use crate::scope::Scope;

pub const USER_AGENT: &str = concat!("VulnPilot/", env!("CARGO_PKG_VERSION"), " (authorized scan)");
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("blocked: {0} is not in scope")]
    OutOfScope(String),
    #[error("blocked: method {0} is not allowed")]
    MethodNotAllowed(String),
    #[error("blocked: POST needs the --active capability and active_ok: true for {0}")]
    ActiveNotPermitted(String),
    #[error("blocked: refusing to POST to an auth/admin endpoint ({0})")]
    SensitiveEndpoint(String),
    #[error("scan stopped")]
    Stopped,
    #[error("invalid url: {0}")]
    InvalidUrl(String),
    #[error("http error: {0}")]
    Http(String),
}

/// Proof that the operator enabled active mode (`--active`). Only [`ScopedClient::active_cap`] makes one.
#[derive(Debug, Clone)]
pub struct ActiveCap(());

pub struct ClientOptions {
    pub audit_log: Option<PathBuf>,
    pub stop: Arc<AtomicBool>,
    pub max_body_bytes: usize,
    pub active_enabled: bool,
    /// Honor HTTP(S)_PROXY from the environment. Off by default.
    pub system_proxy: bool,
    pub timeout: Duration,
    /// Called for every request attempt (sent, blocked or failed) with the same facts the audit log gets.
    /// The desktop app uses it for the live request log on the Scan screen.
    pub observer: Option<RequestObserver>,
}

/// One line of the audit log, as handed to an observer.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RequestNote {
    pub method: String,
    pub host: String,
    pub path: String,
    pub check: String,
    /// Status code, or `BLOCKED:…` / `ERROR:…`.
    pub outcome: String,
}

pub type RequestObserver = Arc<dyn Fn(&RequestNote) + Send + Sync>;

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions {
            audit_log: None,
            stop: Arc::new(AtomicBool::new(false)),
            max_body_bytes: 1024 * 1024,
            active_enabled: false,
            system_proxy: false,
            timeout: Duration::from_secs(15),
            observer: None,
        }
    }
}

type Limiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

struct Inner {
    http: reqwest::Client,
    scope: Scope,
    limiter: Limiter,
    host_limits: HashMap<(String, u16), Arc<Semaphore>>,
    audit: AuditLog,
    stop: Arc<AtomicBool>,
    max_body: usize,
    active_enabled: bool,
    observer: Option<RequestObserver>,
}

impl Inner {
    fn record(&self, method: &str, host: &str, path: &str, check_id: &str, outcome: &str) {
        self.audit.record(method, host, path, check_id, outcome);
        if let Some(o) = &self.observer {
            o(&RequestNote { method: method.into(), host: host.into(), path: path.into(), check: check_id.into(), outcome: outcome.into() });
        }
    }
}

#[derive(Clone)]
pub struct ScopedClient {
    inner: Arc<Inner>,
}

#[derive(Debug)]
pub struct ScopedResponse {
    pub url: Url,
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub truncated: bool,
    /// The server's TLS certificate (DER), for https responses. Read-only recon uses it; nothing else does.
    pub peer_cert: Option<Vec<u8>>,
}

impl ScopedResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers.get_all(name).iter().filter_map(|v| v.to_str().ok()).collect()
    }
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

static SENSITIVE_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(login|log-in|signin|sign-in|logon|auth|oauth|sso|admin|password|passwd|token|session|register|signup|account|wp-login)").unwrap()
});

impl ScopedClient {
    pub fn new(scope: Scope, opts: ClientOptions) -> anyhow::Result<ScopedClient> {
        let mut b = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(opts.timeout)
            .gzip(true)
            .tls_info(true);
        if !opts.system_proxy {
            b = b.no_proxy();
        }
        // Tor mode: the only route is the Tor proxy, and building a client while Tor is not ready is an error
        let http = crate::tor::apply(b)?.build()?;

        // Token bucket with burst 1 = evenly spaced requests; the polite default.
        let rate = NonZeroU32::new(scope.rate_limit_per_sec.max(1)).unwrap();
        let limiter = RateLimiter::direct(Quota::per_second(rate).allow_burst(NonZeroU32::new(1).unwrap()));

        let host_limits = scope
            .hosts
            .iter()
            .map(|h| ((h.hostname().to_string(), h.port()), Arc::new(Semaphore::new(scope.max_concurrency))))
            .collect();

        let audit = AuditLog::open(opts.audit_log.as_deref())?;
        Ok(ScopedClient {
            inner: Arc::new(Inner {
                http,
                scope,
                limiter,
                host_limits,
                audit,
                stop: opts.stop,
                max_body: opts.max_body_bytes,
                active_enabled: opts.active_enabled,
                observer: opts.observer,
            }),
        })
    }

    pub fn scope(&self) -> &Scope {
        &self.inner.scope
    }

    pub fn in_scope(&self, url: &Url) -> bool {
        self.inner.scope.find(url).is_some()
    }

    /// Write an audit line for a non-HTTP action (DNS lookups).
    pub fn audit(&self, method: &str, host: &str, path: &str, check_id: &str, outcome: &str) {
        self.inner.record(method, host, path, check_id, outcome);
    }

    pub fn is_stopped(&self) -> bool {
        self.inner.stop.load(Ordering::Relaxed)
    }

    /// `Some` only when the operator passed `--active`.
    pub fn active_cap(&self) -> Option<ActiveCap> {
        self.inner.active_enabled.then_some(ActiveCap(()))
    }

    pub async fn get(&self, url: &Url, check_id: &str) -> Result<ScopedResponse, ClientError> {
        self.send(Method::GET, url, check_id, &[], None, None).await
    }

    pub async fn get_with_headers(
        &self,
        url: &Url,
        check_id: &str,
        headers: &[(&str, &str)],
    ) -> Result<ScopedResponse, ClientError> {
        self.send(Method::GET, url, check_id, headers, None, None).await
    }

    pub async fn head(&self, url: &Url, check_id: &str) -> Result<ScopedResponse, ClientError> {
        self.send(Method::HEAD, url, check_id, &[], None, None).await
    }

    pub async fn options(&self, url: &Url, check_id: &str) -> Result<ScopedResponse, ClientError> {
        self.send(Method::OPTIONS, url, check_id, &[], None, None).await
    }

    /// Benign POST for the one active check that needs it. Requires the capability token.
    pub async fn post(
        &self,
        url: &Url,
        check_id: &str,
        body: Vec<u8>,
        cap: &ActiveCap,
    ) -> Result<ScopedResponse, ClientError> {
        self.send(Method::POST, url, check_id, &[], Some(body), Some(cap)).await
    }

    /// The choke point (follows in-scope redirects, re-checking every hop).
    pub async fn send(
        &self,
        method: Method,
        url: &Url,
        check_id: &str,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
        cap: Option<&ActiveCap>,
    ) -> Result<ScopedResponse, ClientError> {
        self.send_inner(method, url, check_id, headers, body, cap, true).await
    }

    /// Same policy, scope, limiter and audit, but a 3xx is returned as-is. Used by the scope proxy that
    /// fronts Nuclei: whether to follow a redirect is the caller's decision, and it comes back through here.
    pub async fn send_no_follow(
        &self,
        method: Method,
        url: &Url,
        check_id: &str,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
        cap: Option<&ActiveCap>,
    ) -> Result<ScopedResponse, ClientError> {
        self.send_inner(method, url, check_id, headers, body, cap, false).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_inner(
        &self,
        method: Method,
        url: &Url,
        check_id: &str,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
        cap: Option<&ActiveCap>,
        follow: bool,
    ) -> Result<ScopedResponse, ClientError> {
        let inner = &self.inner;
        let mut current = url.clone();
        let mut hops = 0usize;

        loop {
            if self.is_stopped() {
                return Err(ClientError::Stopped);
            }

            // 2. scope
            let Some(entry) = inner.scope.find(&current) else {
                inner.record(
                    method.as_str(),
                    &host_label(&current),
                    current.path(),
                    check_id,
                    "BLOCKED:out-of-scope",
                );
                return Err(ClientError::OutOfScope(host_label(&current)));
            };

            // 3. method policy
            if let Err(e) = method_allowed(&method, &current, entry.active_ok, cap, inner.active_enabled) {
                inner.record(
                    method.as_str(),
                    &host_label(&current),
                    current.path(),
                    check_id,
                    &format!("BLOCKED:{}", block_reason(&e)),
                );
                return Err(e);
            }

            // 4. rate limit + per-host concurrency
            inner.limiter.until_ready().await;
            let sem = inner
                .host_limits
                .get(&(entry.hostname().to_string(), entry.port()))
                .cloned()
                .expect("every scope host has a semaphore");
            let _permit = sem.acquire_owned().await.map_err(|e| ClientError::Http(e.to_string()))?;
            if self.is_stopped() {
                return Err(ClientError::Stopped);
            }

            let mut req = inner.http.request(method.clone(), current.clone());
            for (k, v) in headers {
                let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| ClientError::Http(e.to_string()))?;
                let value = HeaderValue::from_str(v).map_err(|e| ClientError::Http(e.to_string()))?;
                req = req.header(name, value);
            }
            if let Some(b) = &body {
                req = req.body(b.clone());
            }

            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    inner.record(
                        method.as_str(),
                        &host_label(&current),
                        current.path(),
                        check_id,
                        &format!("ERROR:{}", error_kind(&e)),
                    );
                    return Err(ClientError::Http(error_kind(&e).to_string()));
                }
            };

            let status = resp.status().as_u16();
            // 5. audit (after the outcome is known; blocked/error attempts are logged above)
            inner.record(method.as_str(), &host_label(&current), current.path(), check_id, &status.to_string());

            let resp_headers = resp.headers().clone();
            let redirect_to = if resp.status().is_redirection() && method != Method::POST {
                resp_headers
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|loc| current.join(loc).ok())
            } else {
                None
            };

            let peer_cert = resp.extensions().get::<reqwest::tls::TlsInfo>().and_then(|t| t.peer_certificate()).map(|c| c.to_vec());
            let (body, truncated) = read_capped(resp, inner.max_body).await;
            let result = ScopedResponse { url: current.clone(), status, headers: resp_headers, body, truncated, peer_cert };

            match redirect_to {
                Some(next) if follow && hops < MAX_REDIRECTS => {
                    // The next hop goes back through scope check, method policy, limiter and audit.
                    // An off-scope redirect is refused at the top of the loop; return the 3xx instead.
                    if inner.scope.find(&next).is_none() {
                        inner.record(
                            method.as_str(),
                            &host_label(&next),
                            next.path(),
                            check_id,
                            "BLOCKED:redirect-out-of-scope",
                        );
                        return Ok(result);
                    }
                    hops += 1;
                    current = next;
                }
                _ => return Ok(result),
            }
        }
    }
}

fn method_allowed(
    method: &Method,
    url: &Url,
    host_active_ok: bool,
    cap: Option<&ActiveCap>,
    active_enabled: bool,
) -> Result<(), ClientError> {
    if method == Method::GET || method == Method::HEAD || method == Method::OPTIONS {
        return Ok(());
    }
    if method == Method::POST {
        if cap.is_none() || !active_enabled || !host_active_ok {
            return Err(ClientError::ActiveNotPermitted(host_label(url)));
        }
        if SENSITIVE_PATH.is_match(url.path()) {
            return Err(ClientError::SensitiveEndpoint(url.path().to_string()));
        }
        return Ok(());
    }
    Err(ClientError::MethodNotAllowed(method.to_string()))
}

fn block_reason(e: &ClientError) -> &'static str {
    match e {
        ClientError::MethodNotAllowed(_) => "method",
        ClientError::ActiveNotPermitted(_) => "active-not-permitted",
        ClientError::SensitiveEndpoint(_) => "sensitive-endpoint",
        _ => "policy",
    }
}

fn host_label(url: &Url) -> String {
    match (url.host_str(), url.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_string(),
        _ => "?".to_string(),
    }
}

fn error_kind(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else if e.is_body() || e.is_decode() {
        "body"
    } else {
        "request"
    }
}

async fn read_capped(mut resp: reqwest::Response, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let room = cap.saturating_sub(out.len());
                if chunk.len() > room {
                    out.extend_from_slice(&chunk[..room]);
                    return (out, true);
                }
                out.extend_from_slice(&chunk);
            }
            Ok(None) | Err(_) => return (out, false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope::from_yaml_str(
            "rate_limit_per_sec: 100\nhosts:\n  - host: 127.0.0.1:1\n    scheme: http\n    active_ok: true\n  - host: 127.0.0.1:2\n    scheme: http\n",
        )
        .unwrap()
    }

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[tokio::test]
    async fn out_of_scope_is_refused_before_any_io() {
        let dir = std::env::temp_dir().join(format!("vp-audit-{}", std::process::id()));
        let log = dir.join("a.log");
        let c = ScopedClient::new(scope(), ClientOptions { audit_log: Some(log.clone()), ..Default::default() }).unwrap();
        let err = c.get(&url("http://evil.invalid/steal"), "unit").await.unwrap_err();
        assert!(matches!(err, ClientError::OutOfScope(_)), "{err}");
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("evil.invalid") && text.contains("BLOCKED:out-of-scope"), "{text}");
    }

    #[tokio::test]
    async fn write_methods_are_never_allowed() {
        let c = ScopedClient::new(scope(), ClientOptions { active_enabled: true, ..Default::default() }).unwrap();
        for m in [Method::PUT, Method::PATCH, Method::DELETE, Method::TRACE] {
            let err = c.send(m, &url("http://127.0.0.1:1/x"), "unit", &[], None, c.active_cap().as_ref()).await.unwrap_err();
            assert!(matches!(err, ClientError::MethodNotAllowed(_)), "{err}");
        }
    }

    #[tokio::test]
    async fn post_needs_capability_and_host_opt_in_and_a_safe_path() {
        // no --active: no capability exists at all
        let off = ScopedClient::new(scope(), ClientOptions::default()).unwrap();
        assert!(off.active_cap().is_none());
        let err = off.send(Method::POST, &url("http://127.0.0.1:1/contact"), "u", &[], Some(vec![]), None).await.unwrap_err();
        assert!(matches!(err, ClientError::ActiveNotPermitted(_)), "{err}");

        let on = ScopedClient::new(scope(), ClientOptions { active_enabled: true, ..Default::default() }).unwrap();
        let cap = on.active_cap().unwrap();
        // host without active_ok
        let err = on.post(&url("http://127.0.0.1:2/contact"), "u", vec![], &cap).await.unwrap_err();
        assert!(matches!(err, ClientError::ActiveNotPermitted(_)), "{err}");
        // auth/admin endpoints are refused even with capability + opt-in
        for p in ["/login", "/wp-admin/x", "/api/auth/token", "/user/register"] {
            let err = on.post(&url(&format!("http://127.0.0.1:1{p}")), "u", vec![], &cap).await.unwrap_err();
            assert!(matches!(err, ClientError::SensitiveEndpoint(_)), "{p}: {err}");
        }
    }

    #[tokio::test]
    async fn stop_flag_halts_requests() {
        let stop = Arc::new(AtomicBool::new(false));
        let c = ScopedClient::new(scope(), ClientOptions { stop: stop.clone(), ..Default::default() }).unwrap();
        stop.store(true, Ordering::Relaxed);
        let err = c.get(&url("http://127.0.0.1:1/"), "u").await.unwrap_err();
        assert!(matches!(err, ClientError::Stopped));
    }

    #[tokio::test]
    async fn limiter_spaces_requests() {
        // 10 req/s with burst 1 => 4 limiter acquisitions take >= ~300ms even though the
        // requests themselves fail fast (nothing listens on port 1).
        let s = Scope::from_yaml_str("rate_limit_per_sec: 10\nhosts:\n  - host: 127.0.0.1:1\n    scheme: http\n").unwrap();
        let c = ScopedClient::new(s, ClientOptions::default()).unwrap();
        let t = std::time::Instant::now();
        for _ in 0..4 {
            let _ = c.get(&url("http://127.0.0.1:1/"), "u").await;
        }
        assert!(t.elapsed() >= Duration::from_millis(280), "{:?}", t.elapsed());
    }
}
