//! The capture proxy. Loopback only. For every connection from the browser:
//!
//! * `CONNECT host:port` to an in-scope host covered by the VulnPilot certificate: TLS is terminated with a
//!   certificate for that host, each HTTP request is forwarded unchanged to the real server, and the exchange
//!   is recorded (redacted) and analysed.
//! * `CONNECT` to anything else: a blind byte-for-byte tunnel. Not decrypted, not recorded, only counted.
//! * Plain `http://` requests: forwarded; recorded only when in scope.
//!
//! Nothing is ever modified: requests and responses are relayed as received (minus hop-by-hop headers, as any
//! HTTP proxy must). Upstream connections follow Tor mode. WebSockets are not relayed for in-scope hosts.

use std::convert::Infallible;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1::SendRequest;
use hyper::header::{HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::analyse::{analyse, content_kind, Exchange};
use super::ca::Ca;
use super::capture::{redact_body, redact_header, Entry, EntrySummary, TrafficStore};
use crate::audit::AuditLog;
use crate::scope::Scope;
use crate::tor::{self, Duplex};

const MAX_REQ_BODY: usize = 64 * 1024 * 1024;
const MAX_RESP_BODY: usize = 256 * 1024 * 1024;
const KEEP_REQ_BODY: usize = 256 * 1024;
const KEEP_RESP_BODY: usize = 512 * 1024;
const ANALYSE_BODY: usize = 8 * 1024 * 1024;
const HOP_BY_HOP: &[&str] = &["connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"];

pub type EntryObserver = Arc<dyn Fn(EntrySummary) + Send + Sync>;

pub struct TrafficConfig {
    pub scope: Scope,
    pub ca: Arc<Ca>,
    pub store: Arc<TrafficStore>,
    /// 0 picks a free port (tests).
    pub port: u16,
    pub audit_log: Option<PathBuf>,
    /// Extra roots trusted for upstream servers (tests use a local TLS server).
    pub extra_roots: Vec<CertificateDer<'static>>,
    pub on_entry: Option<EntryObserver>,
    /// Response bodies larger than this are relayed but not kept (headers still are).
    pub keep_body_limit: usize,
}

pub struct TrafficHandle {
    pub addr: SocketAddr,
    cancel: CancellationToken,
}

impl TrafficHandle {
    pub fn stop(&self) {
        self.cancel.cancel();
    }
}

impl Drop for TrafficHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct Ctx {
    scope: Scope,
    ca: Arc<Ca>,
    store: Arc<TrafficStore>,
    tls_client: Arc<rustls::ClientConfig>,
    audit: AuditLog,
    on_entry: Option<EntryObserver>,
    keep_body_limit: usize,
    cancel: CancellationToken,
}

type Body = Full<Bytes>;

fn text(status: StatusCode, msg: impl Into<String>) -> Response<Body> {
    let mut r = Response::new(Full::new(Bytes::from(msg.into())));
    *r.status_mut() = status;
    r.headers_mut().insert(hyper::header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    r
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn client_config(extra: &[CertificateDer<'static>]) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for c in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(c);
    }
    for c in extra {
        roots.add(c.clone()).map_err(|e| anyhow!("{e}"))?;
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()?.with_root_certificates(roots).with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);
impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Open a raw connection to the real server, through Tor when Tor mode is on. Blocked Tor = no connection.
async fn connect_upstream(host: &str, port: u16) -> Result<Box<dyn Duplex>> {
    match tor::state() {
        tor::State::Direct => {
            let s = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port))).await.map_err(|_| anyhow!("timed out connecting to {host}:{port}"))??;
            let _ = s.set_nodelay(true);
            Ok(Box::new(s))
        }
        tor::State::Tor(route) => {
            let (proxy, creds) = route.socks_endpoint().ok_or_else(|| anyhow!("invalid Tor route"))?;
            let s = match creds {
                Some((u, p)) => tokio_socks::tcp::Socks5Stream::connect_with_password(proxy, (host, port), &u, &p).await,
                None => tokio_socks::tcp::Socks5Stream::connect(proxy, (host, port)).await,
            }
            .map_err(|e| anyhow!("Tor could not reach {host}:{port}: {e}"))?;
            Ok(Box::new(s))
        }
        tor::State::Blocked(why) => bail!("Tor mode is on but Tor is not connected ({why}); nothing was sent"),
    }
}

fn in_scope(scope: &Scope, scheme: &str, host: &str, port: u16) -> bool {
    let h = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_string() };
    Url::parse(&format!("{scheme}://{h}:{port}/")).ok().is_some_and(|u| scope.find(&u).is_some())
}

fn split_authority(a: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = a.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':').map(|p| p.parse().ok()).unwrap_or(Some(default_port))?;
        return Some((h.to_string(), port));
    }
    match a.rsplit_once(':') {
        Some((h, p)) => Some((h.to_string(), p.parse().ok()?)),
        None => Some((a.to_string(), default_port)),
    }
}

/// Start capturing. The listener is on 127.0.0.1 only and refuses non-loopback peers.
pub async fn start(cfg: TrafficConfig) -> Result<TrafficHandle> {
    let listener = TcpListener::bind(("127.0.0.1", cfg.port)).await.map_err(|e| anyhow!("cannot listen on 127.0.0.1:{}: {e}", cfg.port))?;
    let addr = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let ctx = Arc::new(Ctx {
        scope: cfg.scope,
        ca: cfg.ca,
        store: cfg.store,
        tls_client: Arc::new(client_config(&cfg.extra_roots)?),
        audit: AuditLog::open(cfg.audit_log.as_deref())?,
        on_entry: cfg.on_entry,
        keep_body_limit: cfg.keep_body_limit,
        cancel: cancel.clone(),
    });
    let c2 = cancel.clone();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = tokio::select! {
                _ = c2.cancelled() => break,
                r = listener.accept() => match r { Ok(x) => x, Err(_) => continue },
            };
            if !peer.ip().is_loopback() {
                continue;
            }
            let ctx = ctx.clone();
            tokio::spawn(async move {
                let svc = {
                    let ctx = ctx.clone();
                    service_fn(move |req: Request<Incoming>| {
                        let ctx = ctx.clone();
                        async move { Ok::<_, Infallible>(handle(ctx, req).await) }
                    })
                };
                let conn = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(sock), svc).with_upgrades();
                tokio::select! { _ = ctx.cancel.cancelled() => {}, _ = conn => {} }
            });
        }
    });
    Ok(TrafficHandle { addr, cancel })
}

async fn handle(ctx: Arc<Ctx>, req: Request<Incoming>) -> Response<Body> {
    if req.method() == Method::CONNECT {
        let Some((host, port)) = req.uri().authority().and_then(|a| split_authority(a.as_str(), 443)) else { return text(StatusCode::BAD_REQUEST, "bad CONNECT target") };
        let scoped = in_scope(&ctx.scope, "https", &host, port);
        let mitm = scoped && ctx.ca.covers(&host);
        if scoped && !mitm {
            ctx.store.note_not_covered(&host);
        }
        let c = ctx.clone();
        tokio::spawn(async move {
            let Ok(up) = hyper::upgrade::on(req).await else { return };
            if mitm {
                if let Err(_e) = intercept(c.clone(), up, host, port).await {
                    c.store.note_error();
                }
            } else {
                c.store.note_passthrough(&host);
                if let Ok(mut upstream) = connect_upstream(&host, port).await {
                    let mut client = TokioIo::new(up);
                    tokio::select! { _ = c.cancel.cancelled() => {}, _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {} }
                } else {
                    c.store.note_error();
                }
            }
        });
        return Response::new(Full::new(Bytes::new()));
    }

    // Plain http through the proxy: absolute-form URI.
    let uri = req.uri().clone();
    match (uri.scheme_str(), uri.authority()) {
        (Some("http"), Some(a)) => {
            let Some((host, port)) = split_authority(a.as_str(), 80) else { return text(StatusCode::BAD_REQUEST, "bad target") };
            let record = in_scope(&ctx.scope, "http", &host, port);
            if !record {
                ctx.store.note_passthrough(&host);
            }
            forward(&ctx, req, "http", &host, port, record, None).await
        }
        (None, None) => self_page(&ctx, uri.path()),
        _ => text(StatusCode::BAD_REQUEST, "VulnPilot Traffic only relays http:// requests and CONNECT tunnels"),
    }
}

/// Requests addressed to the proxy itself: a tiny help page and the certificate download.
fn self_page(ctx: &Ctx, path: &str) -> Response<Body> {
    if path == "/vulnpilot-ca.pem" {
        let mut r = Response::new(Full::new(Bytes::from(ctx.ca.cert_pem.clone())));
        r.headers_mut().insert(hyper::header::CONTENT_TYPE, HeaderValue::from_static("application/x-pem-file"));
        r.headers_mut().insert(hyper::header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"vulnpilot-ca.pem\""));
        return r;
    }
    text(StatusCode::OK, format!("VulnPilot Traffic (read-only capture).\nCertificate: {}\nDownload it at /vulnpilot-ca.pem to import it into a browser.\n", ctx.ca.meta.common_name))
}

async fn intercept(ctx: Arc<Ctx>, io: hyper::upgrade::Upgraded, host: String, port: u16) -> Result<()> {
    let leaf = ctx.ca.leaf(&host)?;
    let mut sc = rustls::ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()?.with_no_client_auth().with_cert_resolver(Arc::new(Fixed(leaf)));
    sc.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = TlsAcceptor::from(Arc::new(sc)).accept(TokioIo::new(io)).await?;
    // one upstream connection per browser connection, reused while it stays open
    let cache: Arc<tokio::sync::Mutex<Option<SendRequest<Body>>>> = Arc::new(tokio::sync::Mutex::new(None));
    let svc = {
        let (ctx, host, cache) = (ctx.clone(), host.clone(), cache.clone());
        service_fn(move |req: Request<Incoming>| {
            let (ctx, host, cache) = (ctx.clone(), host.clone(), cache.clone());
            async move { Ok::<_, Infallible>(forward(&ctx, req, "https", &host, port, true, Some(&cache)).await) }
        })
    };
    let conn = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), svc);
    tokio::select! { _ = ctx.cancel.cancelled() => {}, r = conn => { r?; } }
    Ok(())
}

async fn open_sender(ctx: &Ctx, scheme: &str, host: &str, port: u16) -> Result<SendRequest<Body>> {
    let raw = connect_upstream(host, port).await?;
    let (sender, conn) = if scheme == "https" {
        let name = ServerName::try_from(host.to_string()).map_err(|e| anyhow!("{e}"))?;
        let tls = TlsConnector::from(ctx.tls_client.clone()).connect(name, raw).await.map_err(|e| anyhow!("TLS to {host}: {e}"))?;
        let (s, c) = hyper::client::conn::http1::handshake(TokioIo::new(Box::new(tls) as Box<dyn Duplex>)).await?;
        (s, c)
    } else {
        hyper::client::conn::http1::handshake(TokioIo::new(raw)).await?
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

fn header_pairs(h: &hyper::HeaderMap) -> Vec<(String, String)> {
    h.iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect()
}

fn decode(body: &[u8], encoding: Option<&str>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let r: std::io::Result<usize> = match encoding.map(|e| e.trim().to_ascii_lowercase()) {
        None => return Some(body.to_vec()),
        Some(e) if e == "identity" || e.is_empty() => return Some(body.to_vec()),
        Some(e) if e == "gzip" || e == "x-gzip" => flate2::read::GzDecoder::new(body).take(ANALYSE_BODY as u64).read_to_end(&mut out),
        Some(e) if e == "deflate" => flate2::read::ZlibDecoder::new(body).take(ANALYSE_BODY as u64).read_to_end(&mut out),
        Some(e) if e == "br" => brotli::Decompressor::new(body, 4096).take(ANALYSE_BODY as u64).read_to_end(&mut out),
        Some(_) => return None,
    };
    r.ok().map(|_| out)
}

fn is_text(content_type: &str) -> bool {
    let c = content_type.to_ascii_lowercase();
    c.starts_with("text/") || c.contains("json") || c.contains("xml") || c.contains("javascript") || c.contains("x-www-form-urlencoded") || c.contains("graphql")
}

#[allow(clippy::too_many_arguments)]
async fn forward(ctx: &Ctx, req: Request<Incoming>, scheme: &str, host: &str, port: u16, record: bool, cache: Option<&tokio::sync::Mutex<Option<SendRequest<Body>>>>) -> Response<Body> {
    let started = Instant::now();
    let at = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    let (parts, body) = req.into_parts();
    let path = parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
    if record && parts.headers.get(hyper::header::UPGRADE).is_some() {
        ctx.store.note_error();
        return text(StatusCode::NOT_IMPLEMENTED, "VulnPilot Traffic does not relay WebSockets while capturing. Pause capture to use this feature.");
    }
    let req_headers = header_pairs(&parts.headers);
    let req_body = match Limited::new(body, MAX_REQ_BODY).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, "request body too large for VulnPilot Traffic"),
    };

    // the upstream request: same method, path, headers and body (minus hop-by-hop headers)
    let mut b = Request::builder().method(parts.method.clone()).uri(path.as_str());
    let mut has_host = false;
    for (k, v) in parts.headers.iter() {
        let n = k.as_str();
        if HOP_BY_HOP.contains(&n) {
            continue;
        }
        has_host |= n == "host";
        b = b.header(k, v);
    }
    if !has_host {
        let default = if scheme == "https" { 443 } else { 80 };
        let hv = if port == default { host.to_string() } else { format!("{host}:{port}") };
        b = b.header(hyper::header::HOST, hv);
    }
    let Ok(up_req) = b.body(Full::new(req_body.clone())) else { return text(StatusCode::BAD_REQUEST, "invalid request") };

    let send = async {
        let mut sender = match cache {
            Some(c) => {
                let mut g = c.lock().await;
                match g.take() {
                    Some(s) if s.is_ready() => s,
                    _ => open_sender(ctx, scheme, host, port).await?,
                }
            }
            None => open_sender(ctx, scheme, host, port).await?,
        };
        sender.ready().await?;
        let resp = sender.send_request(up_req).await?;
        if let Some(c) = cache {
            *c.lock().await = Some(sender);
        }
        Ok::<_, anyhow::Error>(resp)
    };
    let resp = match send.await {
        Ok(r) => r,
        Err(e) => {
            ctx.store.note_error();
            if record {
                ctx.audit.record(parts.method.as_str(), host, &path, "traffic", "ERROR:upstream");
            }
            return text(StatusCode::BAD_GATEWAY, format!("VulnPilot could not reach {host}: {e}"));
        }
    };
    let (rparts, rbody) = resp.into_parts();
    let resp_body = match Limited::new(rbody, MAX_RESP_BODY).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return text(StatusCode::BAD_GATEWAY, "response too large for VulnPilot Traffic"),
    };

    let mut out = Response::builder().status(rparts.status);
    for (k, v) in rparts.headers.iter() {
        if HOP_BY_HOP.contains(&k.as_str()) || k == hyper::header::CONTENT_LENGTH {
            continue;
        }
        out = out.header(k, v);
    }
    let response = out.body(Full::new(resp_body.clone())).unwrap_or_else(|_| text(StatusCode::BAD_GATEWAY, "invalid upstream response"));

    if record {
        let status = rparts.status.as_u16();
        ctx.audit.record(parts.method.as_str(), host, &path, "traffic", &status.to_string());
        let resp_headers = header_pairs(&rparts.headers);
        let ct = rparts.headers.get(hyper::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let req_ct = parts.headers.get(hyper::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let decoded = decode(&resp_body, rparts.headers.get(hyper::header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()));
        let body_text = decoded.as_ref().filter(|_| is_text(&ct)).map(|d| String::from_utf8_lossy(&d[..d.len().min(ANALYSE_BODY)]).into_owned());
        let path_only = path.split('?').next().unwrap_or("/").to_string();
        let issues = analyse(&Exchange { method: parts.method.as_str(), scheme, host, path: &path_only, status, req_headers: &req_headers, resp_headers: &resp_headers, body: body_text.as_deref() });

        let (resp_kept, body_note) = match (&body_text, decoded.is_some()) {
            (Some(t), _) if resp_body.len() <= ctx.keep_body_limit => (Some(redact_body(&t.chars().take(KEEP_RESP_BODY).collect::<String>(), &ct)), (t.len() > KEEP_RESP_BODY).then(|| "body shortened for storage".to_string())),
            (Some(_), _) => (None, Some(format!("body not kept: larger than {} KB", ctx.keep_body_limit / 1024))),
            (None, false) => (None, Some("body not kept: unknown content encoding".into())),
            (None, true) if resp_body.is_empty() => (None, None),
            (None, true) => (None, Some(format!("binary body not kept ({})", if ct.is_empty() { "no content type" } else { ct.as_str() }))),
        };
        let req_kept = (!req_body.is_empty() && is_text(&req_ct)).then(|| redact_body(&String::from_utf8_lossy(&req_body[..req_body.len().min(KEEP_REQ_BODY)]), &req_ct));
        let e = Entry {
            id: 0,
            at,
            method: parts.method.to_string(),
            scheme: scheme.into(),
            host: host.to_ascii_lowercase(),
            port,
            path,
            status,
            kind: content_kind(&ct, &path_only).into(),
            duration_ms: started.elapsed().as_millis() as u64,
            req_headers: req_headers.iter().map(|(k, v)| (k.clone(), redact_header(k, v))).collect(),
            req_body: req_kept,
            resp_headers: resp_headers.iter().map(|(k, v)| (k.clone(), redact_header(k, v))).collect(),
            resp_body: resp_kept,
            resp_size: resp_body.len() as u64,
            body_note,
            issues,
        };
        let id = ctx.store.push(e);
        if let (Some(cb), Some(saved)) = (&ctx.on_entry, ctx.store.get(id)) {
            cb(saved.summary());
        }
    }
    response
}

#[allow(dead_code)]
fn _assert_header_types(_: HeaderName) {}
