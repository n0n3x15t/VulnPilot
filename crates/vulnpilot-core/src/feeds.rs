//! `FeedClient`: the ONLY way VulnPilot talks to data feeds (OSV, CISA KEV, FIRST EPSS and the package
//! registries). It is the feed-side twin of `ScopedClient`, and it is deliberately NOT the scan client:
//! feeds are not scan targets and `scope.yaml` must not list them.
//!
//! Guarantees, enforced here rather than by convention:
//! * only hosts that appear in the [`FeedConfig`] can be contacted (everything else is refused and logged);
//! * https only (plain http is accepted for loopback so tests can use a local mock);
//! * POST only to the OSV query endpoints, never anywhere else;
//! * redirects are re-validated against the same allowlist at every hop;
//! * a polite per-host minimum interval, bounded concurrency, timeouts and a response-size cap;
//! * every request is audit-logged (method, host, path, purpose, status).
//!
//! Privacy: audits send package coordinates (ecosystem, name, version) to OSV and package names to the
//! registries. They never send file paths, project names, hostnames or scan findings.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use tokio::sync::{Mutex, Semaphore};
use url::Url;

use crate::audit::AuditLog;

pub const FEED_UA: &str = concat!("VulnPilot/", env!("CARGO_PKG_VERSION"), " (security data sync)");
const MAX_BODY: usize = 32 * 1024 * 1024;
const MAX_REDIRECTS: usize = 3;

#[derive(Debug, Clone)]
pub struct RegistryUrls {
    pub npm: String,
    pub pypi: String,
    /// Sparse index (the same one cargo uses), not the rate-limited crates.io API.
    pub crates_index: String,
    pub go_proxy: String,
    pub rubygems: String,
    pub packagist: String,
}

#[derive(Debug, Clone)]
pub struct FeedConfig {
    pub osv: String,
    pub kev: String,
    pub epss: String,
    pub registries: RegistryUrls,
    /// Honor HTTP(S)_PROXY. On for real runs (feeds are ordinary internet fetches), off for loopback tests.
    pub system_proxy: bool,
    pub audit_log: Option<PathBuf>,
    pub min_interval: Duration,
}

impl Default for FeedConfig {
    fn default() -> Self {
        FeedConfig {
            osv: "https://api.osv.dev".into(),
            kev: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json".into(),
            epss: "https://api.first.org/data/v1/epss".into(),
            registries: RegistryUrls {
                npm: "https://registry.npmjs.org".into(),
                pypi: "https://pypi.org".into(),
                crates_index: "https://index.crates.io".into(),
                go_proxy: "https://proxy.golang.org".into(),
                rubygems: "https://rubygems.org".into(),
                packagist: "https://repo.packagist.org".into(),
            },
            system_proxy: true,
            audit_log: None,
            min_interval: Duration::from_millis(100),
        }
    }
}

#[derive(Debug)]
pub struct FeedResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl FeedResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body).map_err(|e| anyhow!("unexpected response format: {e}"))
    }
}

struct Inner {
    http: reqwest::Client,
    allowed: HashSet<(String, u16)>,
    osv_host: (String, u16),
    next_slot: Mutex<HashMap<String, Instant>>,
    gate: Semaphore,
    min_interval: Duration,
    audit: AuditLog,
}

#[derive(Clone)]
pub struct FeedClient {
    inner: Arc<Inner>,
    pub config: Arc<FeedConfig>,
}

fn host_port(u: &Url) -> Option<(String, u16)> {
    Some((u.host_str()?.to_ascii_lowercase(), u.port_or_known_default()?))
}

fn is_loopback(u: &Url) -> bool {
    matches!(u.host_str(), Some("127.0.0.1") | Some("localhost") | Some("[::1]"))
}

fn check_scheme(u: &Url) -> Result<()> {
    match u.scheme() {
        "https" => Ok(()),
        "http" if is_loopback(u) => Ok(()),
        _ => bail!("feed URLs must use https"),
    }
}

impl FeedClient {
    pub fn new(config: FeedConfig) -> Result<FeedClient> {
        let r = &config.registries;
        let urls = [&config.osv, &config.kev, &config.epss, &r.npm, &r.pypi, &r.crates_index, &r.go_proxy, &r.rubygems, &r.packagist];
        let mut allowed = HashSet::new();
        for raw in urls {
            let u = Url::parse(raw).map_err(|_| anyhow!("invalid feed URL in configuration"))?;
            check_scheme(&u)?;
            allowed.insert(host_port(&u).ok_or_else(|| anyhow!("feed URL has no host"))?);
        }
        let osv_host = host_port(&Url::parse(&config.osv)?).expect("validated above");

        let mut b = reqwest::Client::builder()
            .user_agent(FEED_UA)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .gzip(true);
        if !config.system_proxy {
            b = b.no_proxy();
        }
        let audit = AuditLog::open(config.audit_log.as_deref())?;
        Ok(FeedClient {
            inner: Arc::new(Inner {
                http: crate::tor::apply(b)?.build()?,
                allowed,
                osv_host,
                next_slot: Mutex::new(HashMap::new()),
                gate: Semaphore::new(6),
                min_interval: config.min_interval,
                audit,
            }),
            config: Arc::new(config),
        })
    }

    pub fn is_allowed(&self, url: &Url) -> bool {
        check_scheme(url).is_ok() && host_port(url).is_some_and(|hp| self.inner.allowed.contains(&hp))
    }

    pub async fn get(&self, url: &str, purpose: &str) -> Result<FeedResponse> {
        self.request(reqwest::Method::GET, url, None, purpose).await
    }

    /// POST JSON. Refused for anything but the OSV query endpoints.
    pub async fn post_json(&self, url: &str, body: &serde_json::Value, purpose: &str) -> Result<FeedResponse> {
        self.request(reqwest::Method::POST, url, Some(body.to_string()), purpose).await
    }

    async fn wait_turn(&self, host: &str) {
        let slot = {
            let mut map = self.inner.next_slot.lock().await;
            let now = Instant::now();
            let slot = map.get(host).copied().filter(|s| *s > now).unwrap_or(now);
            map.insert(host.to_string(), slot + self.inner.min_interval);
            slot
        };
        let now = Instant::now();
        if slot > now {
            tokio::time::sleep(slot - now).await;
        }
    }

    async fn request(&self, method: reqwest::Method, url: &str, body: Option<String>, purpose: &str) -> Result<FeedResponse> {
        let inner = &self.inner;
        let tag = format!("feed:{purpose}");
        let mut current = Url::parse(url).map_err(|_| anyhow!("invalid feed URL"))?;

        for hop in 0..=MAX_REDIRECTS {
            let hp = host_port(&current).unwrap_or_default();
            let label = format!("{}:{}", hp.0, hp.1);

            if !self.is_allowed(&current) {
                inner.audit.record(method.as_str(), &label, current.path(), &tag, "BLOCKED:not-a-feed-host");
                bail!("blocked: {} is not a configured feed host", hp.0);
            }
            if method == reqwest::Method::POST && (hp != inner.osv_host || !current.path().starts_with("/v1/query")) {
                inner.audit.record("POST", &label, current.path(), &tag, "BLOCKED:post-not-allowed");
                bail!("blocked: POST is only allowed to the OSV query endpoints");
            }

            let _permit = inner.gate.acquire().await?;
            self.wait_turn(&label).await;

            let mut req = inner.http.request(method.clone(), current.clone());
            if let Some(b) = &body {
                req = req.header("content-type", "application/json").body(b.clone());
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    let kind = if e.is_timeout() { "timeout" } else if e.is_connect() { "connect" } else { "request" };
                    // full cause chain only at debug level (RUST_LOG=vulnpilot_core=debug); it can contain the URL
                    tracing::debug!("feed request to {} failed: {e:?}", hp.0);
                    inner.audit.record(method.as_str(), &label, current.path(), &tag, &format!("ERROR:{kind}"));
                    // `without_url`: query strings and paths are not part of the message
                    bail!("could not reach {} ({kind})", hp.0);
                }
            };
            let status = resp.status().as_u16();
            inner.audit.record(method.as_str(), &label, current.path(), &tag, &status.to_string());

            if resp.status().is_redirection() && method == reqwest::Method::GET {
                if let Some(next) = resp.headers().get("location").and_then(|v| v.to_str().ok()).and_then(|l| current.join(l).ok()) {
                    if hop < MAX_REDIRECTS {
                        current = next;
                        continue;
                    }
                }
            }

            let mut resp = resp;
            let mut out = Vec::new();
            loop {
                match resp.chunk().await {
                    Ok(Some(c)) => {
                        if out.len() + c.len() > MAX_BODY {
                            bail!("response from {} is too large (over {} MiB)", hp.0, MAX_BODY / 1024 / 1024);
                        }
                        out.extend_from_slice(&c);
                    }
                    Ok(None) => break,
                    Err(_) => bail!("connection to {} dropped mid-response", hp.0),
                }
            }
            return Ok(FeedResponse { status, body: out });
        }
        bail!("too many redirects")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> FeedConfig {
        FeedConfig { system_proxy: false, ..FeedConfig::default() }
    }

    #[test]
    fn default_config_allows_exactly_the_known_feeds() {
        let c = FeedClient::new(test_config()).unwrap();
        for ok in [
            "https://api.osv.dev/v1/query",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://api.first.org/data/v1/epss?cve=CVE-2021-44228",
            "https://registry.npmjs.org/lodash/latest",
            "https://index.crates.io/se/rd/serde",
        ] {
            assert!(c.is_allowed(&Url::parse(ok).unwrap()), "{ok}");
        }
        for bad in ["https://evil.example/x", "http://api.osv.dev/v1/query", "https://api.osv.dev.evil.example/", "https://api.osv.dev:8443/", "ftp://api.osv.dev/"] {
            assert!(!c.is_allowed(&Url::parse(bad).unwrap()), "{bad} must be refused");
        }
    }

    #[test]
    fn plain_http_is_only_for_loopback() {
        let mut c = test_config();
        c.osv = "http://127.0.0.1:9/".into();
        assert!(FeedClient::new(c).is_ok());
        let mut c = test_config();
        c.osv = "http://api.osv.dev".into();
        assert!(FeedClient::new(c).is_err());
    }

    #[tokio::test]
    async fn off_list_and_post_requests_are_refused_before_any_io() {
        let dir = std::env::temp_dir().join(format!("vp-feed-{}-{}", std::process::id(), rand::random::<u32>()));
        let log = dir.join("a.log");
        let mut cfg = test_config();
        cfg.audit_log = Some(log.clone());
        let c = FeedClient::new(cfg).unwrap();

        assert!(c.get("https://evil.example/steal", "t").await.unwrap_err().to_string().contains("not a configured feed host"));
        // POST to a feed host that is not OSV, and to an OSV path outside /v1/query
        assert!(c.post_json("https://www.cisa.gov/x", &serde_json::json!({}), "t").await.unwrap_err().to_string().contains("only allowed to the OSV"));
        assert!(c.post_json("https://api.osv.dev/v1/vulns", &serde_json::json!({}), "t").await.is_err());

        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("BLOCKED:not-a-feed-host") && text.contains("BLOCKED:post-not-allowed"), "{text}");
        assert!(text.contains("check=feed:t"));
    }
}
