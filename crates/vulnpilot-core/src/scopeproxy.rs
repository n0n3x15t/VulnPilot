//! `ScopeProxy`: a loopback HTTP proxy that puts third-party scanners (Nuclei) behind the same choke point
//! as every other request.
//!
//! Nuclei makes its own HTTP requests, so it cannot be handed a `ScopedClient`. Instead it is pointed at this
//! proxy (`-proxy`) and given SYNTHETIC target addresses (`127.77.0.N`). Every request it sends arrives here and
//! is forwarded through `ScopedClient::send_no_follow`, so scope, the method policy (GET/HEAD/OPTIONS; POST only
//! when active and the host opted in, never to auth/admin paths), the global rate limit, the per-host concurrency
//! cap, the stop flag and the audit log all apply to scanner traffic too.
//!
//! What the proxy refuses (403, audit-logged): `CONNECT` tunnels (opaque, could reach anywhere), absolute URLs
//! to any host that is not one of the synthetic targets (a template with a hard-coded external URL), and any
//! method the policy rejects. Redirects are not followed here; a `Location` pointing at an in-scope host is
//! rewritten to its synthetic address, and one pointing anywhere else is neutralised, so a scanner that follows
//! redirects comes straight back through the proxy.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use anyhow::{bail, Result};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::Router;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use url::Url;

use crate::client::{ClientError, ScopedClient};
use crate::scope::HostEntry;

const MAX_REQUEST_BODY: usize = 1024 * 1024;
const MAX_TARGETS: usize = 250;
/// Where an off-scope `Location` is pointed: a synthetic authority that maps to nothing, so following it is refused.
const BLOCKED_AUTHORITY: &str = "127.77.0.254";

#[derive(Default)]
pub struct ProxyStats {
    pub requests: AtomicUsize,
    pub blocked: AtomicUsize,
}

struct ProxyState {
    client: ScopedClient,
    /// synthetic authority (`127.77.0.1`) -> the real host entry
    targets: HashMap<String, HostEntry>,
    check_id: String,
    /// Allow POST (still subject to the host's `active_ok` and the sensitive-path rule inside `ScopedClient`).
    active: bool,
    stats: Arc<ProxyStats>,
}

pub struct ScopeProxy {
    pub addr: SocketAddr,
    /// `(synthetic URL to give the scanner, real host)`, in target order.
    pub targets: Vec<(String, HostEntry)>,
    pub stats: Arc<ProxyStats>,
    handle: JoinHandle<()>,
}

impl Drop for ScopeProxy {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn synthetic(i: usize) -> String {
    format!("127.77.0.{}", i + 1)
}

impl ScopeProxy {
    /// Start a proxy that serves exactly `hosts` (all of which must already be in the client's scope).
    pub async fn start(client: ScopedClient, hosts: &[HostEntry], check_id: &str, active: bool) -> Result<ScopeProxy> {
        if hosts.is_empty() {
            bail!("no hosts for the scope proxy");
        }
        if hosts.len() > MAX_TARGETS {
            bail!("too many targets for one scanner run ({} > {MAX_TARGETS})", hosts.len());
        }
        let mut map = HashMap::new();
        let mut targets = Vec::new();
        for (i, h) in hosts.iter().enumerate() {
            // never proxy a host the scope file does not list
            if client.scope().find(&h.base_url()).is_none() {
                bail!("{} is not in scope", h.host);
            }
            let auth = synthetic(i);
            targets.push((format!("http://{auth}/"), h.clone()));
            map.insert(auth, h.clone());
        }
        let stats = Arc::new(ProxyStats::default());
        let state = Arc::new(ProxyState { client, targets: map, check_id: check_id.to_string(), active, stats: stats.clone() });
        let app = Router::new().fallback(handle).with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(ScopeProxy { addr, targets, stats, handle })
    }

    /// The value for the scanner's `-proxy` flag.
    pub fn proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    /// Map a URL the scanner reported (it only knows synthetic addresses) back to the real host and `path?query`.
    pub fn to_real(&self, scanner_url: &str) -> Option<(HostEntry, String)> {
        let u = Url::parse(scanner_url).ok()?;
        let host = u.host_str()?;
        let (_, entry) = self.targets.iter().find(|(t, _)| Url::parse(t).ok().and_then(|x| x.host_str().map(|h| h == host)).unwrap_or(false))?;
        let mut ep = u.path().to_string();
        if let Some(q) = u.query() {
            ep.push('?');
            ep.push_str(q);
        }
        Some((entry.clone(), ep))
    }
}

fn deny(status: StatusCode, msg: &str) -> Response {
    let mut r = Response::new(Body::from(format!("blocked by VulnPilot: {msg}\n")));
    *r.status_mut() = status;
    r.headers_mut().insert("content-type", HeaderValue::from_static("text/plain"));
    r.headers_mut().insert("x-vulnpilot-proxy", HeaderValue::from_static("blocked"));
    r
}

const HOP_BY_HOP: &[&str] = &[
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
];
/// Request headers we never forward: the proxy sets its own (honest User-Agent, Host, decoding).
const DROP_REQUEST: &[&str] = &["host", "user-agent", "accept-encoding", "content-length", "expect"];
const DROP_RESPONSE: &[&str] = &["content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive"];

async fn handle(State(st): State<Arc<ProxyState>>, req: Request) -> Response {
    st.stats.requests.fetch_add(1, Ordering::Relaxed);
    let method = req.method().clone();

    let blocked = |why: &str, status: StatusCode, host: &str, path: &str| -> Response {
        st.stats.blocked.fetch_add(1, Ordering::Relaxed);
        st.client.audit(method.as_str(), host, path, &st.check_id, &format!("BLOCKED:{why}"));
        deny(status, why)
    };

    // Opaque tunnels could reach any host: never.
    if method == Method::CONNECT {
        let auth = req.uri().authority().map(|a| a.to_string()).unwrap_or_default();
        return blocked("connect-tunnel", StatusCode::FORBIDDEN, &auth, "-");
    }

    // The target is either in the absolute-form URI (proxy request) or the Host header (direct request).
    let uri_host = req.uri().host().map(str::to_string);
    let header_host = req.headers().get("host").and_then(|v| v.to_str().ok()).map(|h| h.split(':').next().unwrap_or(h).to_string());
    let authority = uri_host.or(header_host).unwrap_or_default();
    let path_and_query = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
    let path_only = req.uri().path().to_string();

    let Some(entry) = st.targets.get(&authority) else {
        return blocked("off-scope-or-unknown-target", StatusCode::FORBIDDEN, &authority, &path_only);
    };

    // Build the real URL by setting path and query on the real base: never by joining, so a path like
    // `//evil.example/x` cannot change the host.
    let mut real = entry.base_url();
    let (p, q) = match path_and_query.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (path_and_query.clone(), None),
    };
    real.set_path(if p.is_empty() { "/" } else { &p });
    real.set_query(q.as_deref());
    if st.client.scope().find(&real).is_none() {
        return blocked("out-of-scope", StatusCode::FORBIDDEN, &authority, &path_only);
    }

    // headers to forward
    let mut fwd: Vec<(String, String)> = Vec::new();
    for (k, v) in req.headers() {
        let name = k.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&name.as_str()) || DROP_REQUEST.contains(&name.as_str()) {
            continue;
        }
        if let Ok(v) = v.to_str() {
            fwd.push((name, v.to_string()));
        }
    }

    let body = match axum::body::to_bytes(req.into_body(), MAX_REQUEST_BODY).await {
        Ok(b) => b,
        Err(_) => return blocked("request-too-large", StatusCode::PAYLOAD_TOO_LARGE, &authority, &path_only),
    };
    let body = if body.is_empty() { None } else { Some(body.to_vec()) };

    let hdrs: Vec<(&str, &str)> = fwd.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let cap = if st.active { st.client.active_cap() } else { None };
    let result = st.client.send_no_follow(method.clone(), &real, &st.check_id, &hdrs, body, cap.as_ref()).await;

    let resp = match result {
        Ok(r) => r,
        Err(e) => {
            st.stats.blocked.fetch_add(1, Ordering::Relaxed);
            return match e {
                ClientError::Stopped => deny(StatusCode::SERVICE_UNAVAILABLE, "scan stopped"),
                ClientError::Http(_) => deny(StatusCode::BAD_GATEWAY, "upstream request failed"),
                // scope / method / sensitive-path policy: already audit-logged by ScopedClient
                other => deny(StatusCode::FORBIDDEN, &other.to_string()),
            };
        }
    };

    let mut out = Response::new(if method == Method::HEAD { Body::empty() } else { Body::from(resp.body.clone()) });
    *out.status_mut() = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::BAD_GATEWAY);
    for (k, v) in resp.headers.iter() {
        let name = k.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&name.as_str()) || DROP_RESPONSE.contains(&name.as_str()) {
            continue;
        }
        let value = if name == "location" { rewrite_location(&st, &real, v.to_str().unwrap_or("")) } else { v.to_str().unwrap_or("").to_string() };
        if let (Ok(n), Ok(val)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(&value)) {
            out.headers_mut().append(n, val);
        }
    }
    out.headers_mut().insert("x-vulnpilot-proxy", HeaderValue::from_static("1"));
    out
}

/// In-scope absolute redirects go back through the proxy; everything else absolute is neutralised.
fn rewrite_location(st: &ProxyState, current: &Url, loc: &str) -> String {
    let Ok(target) = current.join(loc) else { return format!("http://{BLOCKED_AUTHORITY}/") };
    if let Some(entry) = st.client.scope().find(&target) {
        if let Some((auth, _)) = st.targets.iter().find(|(_, h)| h.host == entry.host) {
            let mut rel = target.path().to_string();
            if let Some(q) = target.query() {
                rel.push('?');
                rel.push_str(q);
            }
            return format!("http://{auth}{rel}");
        }
    }
    format!("http://{BLOCKED_AUTHORITY}/__vulnpilot_blocked_redirect__")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_authorities_are_distinct_loopback_addresses() {
        assert_eq!(synthetic(0), "127.77.0.1");
        assert_eq!(synthetic(9), "127.77.0.10");
        assert_ne!(synthetic(0), BLOCKED_AUTHORITY);
        assert!(synthetic(MAX_TARGETS - 1) != BLOCKED_AUTHORITY, "the blocked address is never a target");
    }
}
