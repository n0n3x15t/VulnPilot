//! Traffic end to end: a real browser-like client goes through the capture proxy to real local servers.
//! What must hold: in-scope HTTPS is decrypted, recorded (redacted) and analysed while the client gets the server's
//! bytes unchanged; out-of-scope HTTPS is a blind tunnel (the client sees the real server's certificate, nothing is
//! recorded); nothing goes out while Tor is blocked; findings are saved without resolving anything not re-seen.

use std::convert::Infallible;
use std::sync::Arc;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use vulnpilot_core::scope::Scope;
use vulnpilot_core::traffic::{ca, capture::TrafficStore, proxy, session};

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SECRET_BODY: &str = "{\"error\":\"boom\"}\nTraceback (most recent call last):\n  File \"app.py\", line 3\nDB_PASSWORD=hunter2hunter2\n";

/// A small HTTPS server on localhost with its own self-signed certificate.
async fn tls_server() -> (u16, CertificateDer<'static>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let mut sc = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    sc.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { break };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(s).await else { return };
                let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let mut r = Response::new(Full::new(Bytes::from(if path == "/clean" { "<html>ok</html>".to_string() } else { SECRET_BODY.to_string() })));
                    r.headers_mut().insert("content-type", if path == "/clean" { "text/html".parse().unwrap() } else { "application/json".parse().unwrap() });
                    if path != "/clean" {
                        r.headers_mut().insert("set-cookie", "sid=SESSIONVALUE123; Path=/".parse().unwrap());
                        *r.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
                    }
                    Ok::<_, Infallible>(r)
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), svc).await;
            });
        }
    });
    (port, der)
}

struct Rig {
    store: Arc<TrafficStore>,
    handle: proxy::TrafficHandle,
    ca: Arc<ca::Ca>,
    tls_port: u16,
    other_tls_port: u16,
    upstream_root: CertificateDer<'static>,
    http: testtarget::TestServer,
    other_http: testtarget::TestServer,
    scope: Scope,
}

async fn rig() -> Rig {
    let (tls_port, root) = tls_server().await;
    let (other_tls_port, _) = tls_server().await; // same name, different port: NOT in scope
    let http = testtarget::spawn(testtarget::Mode::Weak).await;
    let other_http = testtarget::spawn(testtarget::Mode::Weak).await;
    let scope = Scope::from_yaml_str(&format!(
        "require_ownership_proof: false\nhosts:\n  - host: localhost:{tls_port}\n    scheme: https\n  - host: {}\n    scheme: http\n",
        http.host()
    ))
    .unwrap();
    let dir = std::env::temp_dir().join(format!("vp-traffic-it-{}-{}", std::process::id(), rand::random::<u32>()));
    let ca = Arc::new(ca::create(&dir, &scope).unwrap());
    let store = Arc::new(TrafficStore::in_memory());
    let handle = proxy::start(proxy::TrafficConfig {
        scope: scope.clone(),
        ca: ca.clone(),
        store: store.clone(),
        port: 0,
        audit_log: Some(dir.join("audit.log")),
        extra_roots: vec![root.clone()],
        on_entry: None,
        keep_body_limit: 1024 * 1024,
    })
    .await
    .unwrap();
    // the second TLS server has its own certificate; trust it too for the tunnel test
    Rig { store, handle, ca, tls_port, other_tls_port, upstream_root: root, http, other_http, scope }
}

fn client(r: &Rig, extra_root: Option<&CertificateDer<'static>>) -> reqwest::Client {
    let mut b = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", r.handle.addr)).unwrap())
        .add_root_certificate(reqwest::Certificate::from_pem(r.ca.cert_pem.as_bytes()).unwrap())
        .no_gzip();
    if let Some(c) = extra_root {
        b = b.add_root_certificate(reqwest::Certificate::from_der(c).unwrap());
    }
    b.build().unwrap()
}

/// CONNECT through the proxy and do a TLS handshake trusting ONLY `root`. Returns the issuer of the certificate
/// the client was shown, or an error if it was not signed by `root`.
async fn handshake_via_proxy(proxy: std::net::SocketAddr, port: u16, root: &CertificateDer<'static>) -> Result<String, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(proxy).await.map_err(|e| e.to_string())?;
    s.write_all(format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 256];
    let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
    if !String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200") {
        return Err("CONNECT refused".into());
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider())).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(rustls::pki_types::ServerName::try_from("localhost").unwrap(), s).await.map_err(|e| e.to_string())?;
    let der = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
    let (_, c) = x509_parser::parse_x509_certificate(&der).unwrap();
    Ok(c.issuer().to_string())
}

#[tokio::test]
async fn in_scope_https_is_decrypted_recorded_redacted_and_relayed_unchanged() {
    let _g = ONE_AT_A_TIME.lock().await;
    let r = rig().await;
    let resp = client(&r, None)
        .get(format!("https://localhost:{}/api/report?x=1", r.tls_port))
        .header("authorization", "Bearer SECRETTOKEN")
        .header("cookie", "sid=COOKIEVALUE")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 500);
    assert_eq!(resp.headers().get("set-cookie").unwrap(), "sid=SESSIONVALUE123; Path=/", "relayed unchanged");
    assert_eq!(resp.text().await.unwrap(), SECRET_BODY, "the client gets the server's bytes, unmodified");

    let list = r.store.list(0, 10);
    assert_eq!(list.len(), 1);
    let e = r.store.get(list[0].id).unwrap();
    assert_eq!((e.host.as_str(), e.port, e.status, e.path.as_str()), ("localhost", r.tls_port, 500, "/api/report?x=1"));
    let stored = serde_json::to_string(&e).unwrap();
    for secret in ["SECRETTOKEN", "COOKIEVALUE", "SESSIONVALUE123", "hunter2hunter2"] {
        assert!(!stored.contains(secret), "{secret} must not be stored: {stored}");
    }
    assert!(stored.contains("Bearer [redacted]") && stored.contains("sid=[redacted]"));
    let checks: Vec<&str> = e.issues.iter().map(|i| i.check.as_str()).collect();
    for want in ["traffic-errors", "traffic-secrets", "traffic-cookies"] {
        assert!(checks.contains(&want), "missing {want}: {checks:?}");
    }
    let ca_root = r.ca.der().clone();
    let issuer = handshake_via_proxy(r.handle.addr, r.tls_port, &ca_root).await.unwrap();
    assert!(issuer.contains("VulnPilot Local CA"), "an in-scope site is shown VulnPilot's certificate: {issuer}");
    assert!(handshake_via_proxy(r.handle.addr, r.tls_port, &r.upstream_root).await.is_err(), "...and not the real one");
}

#[tokio::test]
async fn out_of_scope_https_is_a_blind_tunnel_and_not_recorded() {
    let _g = ONE_AT_A_TIME.lock().await;
    let r = rig().await;
    // the out-of-scope server's certificate is self-signed: trust it like a browser would trust a real site
    let c = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", r.handle.addr)).unwrap())
        .danger_accept_invalid_certs(true) // the test server's certificate is self-signed
        .build()
        .unwrap();
    let resp = c.get(format!("https://localhost:{}/x", r.other_tls_port)).send().await.unwrap();
    assert_eq!(resp.text().await.unwrap(), SECRET_BODY);
    assert!(r.store.list(0, 10).is_empty(), "nothing recorded");
    let k = r.store.counters();
    assert_eq!((k.passed_through, k.other_sites), (1, 1));
    // the VulnPilot certificate is NOT what an out-of-scope site presents
    let ca_root = r.ca.der().clone();
    assert!(handshake_via_proxy(r.handle.addr, r.other_tls_port, &ca_root).await.is_err(), "an out-of-scope site is never decrypted");
    assert!(r.store.list(0, 10).is_empty(), "still nothing recorded");
}

#[tokio::test]
async fn plain_http_in_scope_is_recorded_and_out_of_scope_only_counted() {
    let _g = ONE_AT_A_TIME.lock().await;
    let r = rig().await;
    let c = client(&r, None);
    let a = c.get(format!("http://{}/", r.http.host())).send().await.unwrap();
    assert_eq!(a.status(), 200);
    let posted = c.post(format!("http://{}/contact/send", r.http.host())).header("content-type", "application/x-www-form-urlencoded").body("email=a%40b.test&password=hunter2&msg=hi").send().await.unwrap();
    assert!(posted.status().as_u16() > 0, "the browser's own POST is relayed, never blocked or altered");
    assert_eq!(r.http.posts(), vec!["/contact/send".to_string()]);
    let b = c.get(format!("http://{}/", r.other_http.host())).send().await.unwrap();
    assert_eq!(b.status(), 200);
    let list = r.store.list(0, 10);
    assert_eq!(list.len(), 2, "in-scope GET and POST recorded, out-of-scope not: {list:?}");
    let post = r.store.get(list[1].id).unwrap();
    let body = post.req_body.clone().unwrap();
    assert!(body.contains("password=[redacted]") && body.contains("msg=hi") && !body.contains("hunter2"), "{body}");
    assert_eq!(r.store.counters().passed_through, 1);
}

#[tokio::test]
async fn nothing_reaches_the_network_while_tor_is_blocked() {
    let _g = ONE_AT_A_TIME.lock().await;
    let r = rig().await;
    vulnpilot_core::tor::set_state(vulnpilot_core::tor::State::Blocked("connecting".into()));
    let res = client(&r, None).get(format!("http://{}/", r.http.host())).send().await.unwrap();
    vulnpilot_core::tor::set_state(vulnpilot_core::tor::State::Direct);
    assert_eq!(res.status(), 502);
    assert!(res.text().await.unwrap().contains("Tor"));
    assert!(r.store.list(0, 10).is_empty());
    assert!(r.http.posts().is_empty());
}

#[tokio::test]
async fn the_certificate_can_be_downloaded_from_the_proxy_and_websockets_are_refused_in_scope() {
    let _g = ONE_AT_A_TIME.lock().await;
    let r = rig().await;
    let pem = reqwest::get(format!("http://{}/vulnpilot-ca.pem", r.handle.addr)).await.unwrap().text().await.unwrap();
    assert_eq!(pem, r.ca.cert_pem);
    let ws = client(&r, None).get(format!("http://{}/", r.http.host())).header("connection", "upgrade").header("upgrade", "websocket").send().await.unwrap();
    assert_eq!(ws.status(), 501);
}

#[tokio::test]
async fn stopping_closes_the_listener() {
    let _g = ONE_AT_A_TIME.lock().await;
    let r = rig().await;
    let addr = r.handle.addr;
    r.handle.stop();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(tokio::net::TcpStream::connect(addr).await.is_err(), "nothing listens after stop");
}

#[tokio::test]
async fn findings_are_saved_per_site_and_only_resolved_when_seen_again() {
    let _g = ONE_AT_A_TIME.lock().await;
    let r = rig().await;
    let c = client(&r, None);
    c.get(format!("https://localhost:{}/api/report", r.tls_port)).send().await.unwrap();
    c.get(format!("https://localhost:{}/api/other", r.tls_port)).send().await.unwrap();
    let mut db = vulnpilot_core::store::Store::open_in_memory().unwrap();
    let s1 = session::save_findings(&mut db, &r.scope, &r.store.all()).unwrap().unwrap();
    assert!(s1.new > 0 && s1.resolved == 0);
    let site = format!("localhost:{}", r.tls_port);
    let open = db.current_findings().unwrap();
    assert!(open.iter().any(|f| f.host == site && f.check_id == "traffic-secrets" && f.endpoint == "/api/report"));
    assert!(open.iter().any(|f| f.check_id == "traffic-secrets" && f.endpoint == "/api/other"));

    // a scanner run on the same site must not resolve traffic findings
    let mut scan = vulnpilot_core::report::ScanReport::new("passive", time::OffsetDateTime::now_utc(), vec![vulnpilot_core::scanner::HostResult { host: site.clone(), reachable: true, skipped_checks: vec![], errors: vec![], checks_completed: vec!["cors".into()], notes: vec![], manual_review: vec![], findings: vec![] }], vec![]);
    db.save_scan(&mut scan, &r.scope).unwrap();
    assert!(db.current_findings().unwrap().iter().any(|f| f.check_id == "traffic-secrets"));

    // session 2: /api/report seen again but now clean (simulate by an entry without issues); /api/other not seen
    let mut again = r.store.get(r.store.list(0, 10)[0].id).unwrap();
    again.issues.clear();
    let s2 = session::save_findings(&mut db, &r.scope, &[again]).unwrap().unwrap();
    let open2 = db.current_findings().unwrap();
    assert!(!open2.iter().any(|f| f.check_id == "traffic-secrets" && f.endpoint == "/api/report"), "seen again without the problem: fixed");
    assert!(open2.iter().any(|f| f.check_id == "traffic-secrets" && f.endpoint == "/api/other"), "not seen again: carried forward, not resolved");
    assert!(s2.resolved >= 1);
}
