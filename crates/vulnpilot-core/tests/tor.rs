//! Tor mode: all traffic through Tor, no direct fallback, no local DNS. These tests use a stand-in Tor (a SOCKS5
//! proxy we control) because the sandbox cannot reach the real Tor network; what they prove is that VulnPilot only
//! ever talks to the proxy and hands it host NAMES (so Tor, not this machine, resolves them).
//! Everything shares the process-wide Tor switch, so the tests run one at a time.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vulnpilot_core::client::{ClientOptions, ScopedClient};
use vulnpilot_core::scope::Scope;
use vulnpilot_core::tor::{self, Connector, Duplex, State};

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// "Tor": connects every request to `forward_to`, whatever name was asked for, and remembers what was asked.
struct FakeTor {
    forward_to: u16,
    asked: Arc<Mutex<Vec<(String, u16)>>>,
}

type Asked = Arc<Mutex<Vec<(String, u16)>>>;

async fn start_fake(forward_to: u16) -> (tor::TorRoute, tokio::task::JoinHandle<()>, Asked) {
    let asked: Asked = Default::default();
    let (route, task) = tor::serve_socks(Arc::new(FakeTor { forward_to, asked: asked.clone() })).await.unwrap();
    (route, task, asked)
}

#[async_trait]
impl Connector for FakeTor {
    async fn connect(&self, host: &str, port: u16) -> std::io::Result<Box<dyn Duplex>> {
        self.asked.lock().unwrap().push((host.to_string(), port));
        if host == "refuse.test" {
            return Err(std::io::Error::other("refused"));
        }
        Ok(Box::new(TcpStream::connect(("127.0.0.1", self.forward_to)).await?))
    }
}

fn scope_for(host: &str) -> Scope {
    Scope::from_yaml_str(&format!("rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {host}\n    scheme: http\n")).unwrap()
}

#[tokio::test]
async fn requests_reach_the_target_only_through_the_tor_proxy_and_by_name() {
    let _g = ONE_AT_A_TIME.lock().await;
    let srv = testtarget::spawn(testtarget::Mode::Hardened).await;
    let (route, _task, asked) = start_fake(srv.addr.port()).await;
    tor::set_state(State::Tor(route));
    // an HTTP proxy in the environment must be ignored in Tor mode
    std::env::set_var("HTTP_PROXY", "http://127.0.0.1:1");
    std::env::set_var("http_proxy", "http://127.0.0.1:1");

    // `hidden.test` does not exist in DNS: it can only work if the NAME is passed to the proxy
    let scope = scope_for("hidden.test:8088");
    let client = ScopedClient::new(scope.clone(), ClientOptions { system_proxy: true, ..Default::default() }).unwrap();
    let url = scope.hosts[0].base_url();
    let r = client.get(&url, "test").await.expect("through the proxy");
    assert_eq!(r.status, 200);
    assert_eq!(asked.lock().unwrap().clone(), vec![("hidden.test".to_string(), 8088)]);

    tor::set_state(State::Direct);
}

#[tokio::test]
async fn there_is_no_direct_fallback_when_the_proxy_is_down() {
    let _g = ONE_AT_A_TIME.lock().await;
    let srv = testtarget::spawn(testtarget::Mode::Hardened).await;
    // a port nobody listens on
    let dead = { let l = TcpListener::bind("127.0.0.1:0").await.unwrap(); l.local_addr().unwrap() };
    tor::set_state(State::Tor(tor::external_route(&dead.to_string()).unwrap()));

    // the target is a literal, reachable address: a direct connection WOULD succeed, so a success here would be a leak
    let scope = scope_for(&srv.host());
    let client = ScopedClient::new(scope.clone(), ClientOptions::default()).unwrap();
    let r = client.get(&scope.hosts[0].base_url(), "test").await;
    assert!(r.is_err(), "must not fall back to a direct connection: {r:?}");
    tor::set_state(State::Direct);
}

#[tokio::test]
async fn while_tor_is_not_ready_nothing_can_even_be_built() {
    let _g = ONE_AT_A_TIME.lock().await;
    tor::set_state(State::Blocked("connecting".into()));
    let scope = scope_for("a.example.invalid");
    let e = ScopedClient::new(scope, ClientOptions::default()).err().expect("scan client refused").to_string();
    assert!(e.contains("Tor is not connected"), "{e}");
    assert!(vulnpilot_core::feeds::FeedClient::new(vulnpilot_core::feeds::FeedConfig::default()).is_err(), "feed client refused");
    assert!(vulnpilot_core::alert::SlackSink::new("https://hooks.slack.com/services/T000/B000/XXXX").is_err(), "alert client refused");
    assert!(tor::DohDns::new().is_err(), "DNS refused");
    assert!(tor::resolver().is_err());
    tor::set_state(State::Direct);
    assert!(tor::resolver().is_ok(), "back to the system resolver when Tor mode is off");
}

#[tokio::test]
async fn local_and_private_targets_are_skipped_in_tor_mode_with_a_reason() {
    let _g = ONE_AT_A_TIME.lock().await;
    let srv = testtarget::spawn(testtarget::Mode::Hardened).await;
    let (route, _t, asked) = start_fake(srv.addr.port()).await;
    tor::set_state(State::Tor(route));

    let scope = scope_for(&srv.host()); // 127.0.0.1:port
    let dir = std::env::temp_dir().join(format!("vp-tor-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = vulnpilot_core::pipeline::run_scan(
        vulnpilot_core::pipeline::ScanRequest {
            scope,
            hosts: vec![],
            active: false,
            nuclei: None,
            db_path: dir.join("db"),
            audit_log: dir.join("audit.log"),
            threat_path: dir.join("threat.json"),
            token_path: dir.join("tokens.json"),
            system_proxy: false,
            stop: Default::default(),
        },
        None,
    )
    .await
    .unwrap();
    assert!(out.report.skipped.iter().any(|s| s.reason.contains("Tor exit nodes cannot reach")), "{:?}", out.report.skipped);
    assert!(asked.lock().unwrap().is_empty(), "nothing was sent for a skipped host");

    let e = vulnpilot_core::pipeline::run_recon(vulnpilot_core::pipeline::ReconRequest {
        scope: scope_for(&srv.host()),
        host: srv.host(),
        tools: vec![vulnpilot_core::recon::Tool::Http],
        audit_log: dir.join("a2.log"),
        token_path: dir.join("tokens.json"),
        system_proxy: false,
        stop: Default::default(),
        script_baseline: None,
        resolver: None,
    })
    .await
    .unwrap_err();
    assert!(e.to_string().contains("Tor exit nodes cannot reach"), "{e}");
    tor::set_state(State::Direct);
}

#[tokio::test]
async fn the_local_socks_server_wants_the_password_and_only_connects() {
    let _g = ONE_AT_A_TIME.lock().await;
    let srv = testtarget::spawn(testtarget::Mode::Hardened).await;
    let (route, _t, asked) = start_fake(srv.addr.port()).await;
    let addr = route.display(); // socks5h://127.0.0.1:PORT (no credentials shown)
    assert!(!addr.contains("vulnpilot:") && !format!("{route:?}").contains('@'), "credentials must not leak into display/debug: {route:?}");
    let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();

    // no-auth client is refused
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    s.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [5, 0xff], "no acceptable method without the password");

    // wrong password is refused
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(&[5, 1, 2]).await.unwrap();
    s.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [5, 2]);
    let mut auth = vec![1, 3];
    auth.extend_from_slice(b"bad");
    auth.push(5);
    auth.extend_from_slice(b"wrong");
    s.write_all(&auth).await.unwrap();
    s.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp[1], 1, "auth failure");
    assert!(asked.lock().unwrap().is_empty(), "nothing is connected for an unauthenticated client");
}

#[tokio::test]
async fn a_refused_upstream_surfaces_as_an_error_not_a_direct_connection() {
    let _g = ONE_AT_A_TIME.lock().await;
    let srv = testtarget::spawn(testtarget::Mode::Hardened).await;
    let (route, _t, _asked) = start_fake(srv.addr.port()).await;
    tor::set_state(State::Tor(route));
    let scope = scope_for("refuse.test:80");
    let client = ScopedClient::new(scope.clone(), ClientOptions::default()).unwrap();
    assert!(client.get(&scope.hosts[0].base_url(), "t").await.is_err());
    tor::set_state(State::Direct);
}

#[test]
fn external_routes_must_be_loopback() {
    assert!(tor::external_route("127.0.0.1:9050").is_ok());
    assert!(tor::external_route("[::1]:9150").is_ok());
    assert!(tor::external_route("192.168.1.5:9050").is_err());
    assert!(tor::external_route("example.com:9050").is_err());
    assert!(tor::external_route("9050").is_err());
}

#[test]
fn dns_over_https_answers_are_parsed() {
    let txt = r#"{"Status":0,"Answer":[{"name":"x.test","type":16,"TTL":60,"data":"\"v=spf1 \" \"-all\""}]}"#;
    let r = tor::parse_doh(txt).unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(tor::unquote_txt(&r[0].1), "v=spf1 -all");
    assert!(tor::parse_doh(r#"{"Status":3}"#).unwrap().is_empty(), "NXDOMAIN is an empty answer");
    assert!(tor::parse_doh(r#"{"Status":2}"#).is_err(), "SERVFAIL is an error");
    assert!(tor::parse_doh("<html>").is_err());
    assert_eq!(tor::unquote_txt(r#""a\"b""#), "a\"b");
}

#[test]
fn local_addresses_are_recognised() {
    for h in ["localhost", "127.0.0.1", "10.1.2.3", "192.168.0.9", "169.254.1.1", "::1", "[::1]", "fd12::1", "printer.local", "db.internal"] {
        assert!(tor::unreachable_reason(h).is_some(), "{h}");
    }
    for h in ["example.com", "93.184.216.34", "2606:4700::1111"] {
        assert!(tor::unreachable_reason(h).is_none(), "{h}");
    }
}

#[tokio::test]
async fn the_manager_fails_closed_and_recovers() {
    let _g = ONE_AT_A_TIME.lock().await;
    let m = tor::TorManager::new();
    let dir = std::env::temp_dir().join("vp-tor-mgr");
    assert_eq!(m.status().state, "off");

    // external Tor that is not running: error, and traffic is BLOCKED (not direct)
    let dead = { let l = TcpListener::bind("127.0.0.1:0").await.unwrap(); l.local_addr().unwrap() };
    let st = m.set(true, "external", Some(dead.to_string()), &dir).await.unwrap();
    assert_eq!(st.state, "error", "{st:?}");
    assert!(tor::route().is_err(), "blocked after a failure");
    assert!(ScopedClient::new(scope_for("a.example.invalid"), ClientOptions::default()).is_err());

    // a non-loopback external address is refused
    assert_eq!(m.set(true, "external", Some("10.0.0.5:9050".into()), &dir).await.unwrap().state, "error");
    assert!(tor::route().is_err());

    // external Tor that is listening: ready, requests use it
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let st = m.set(true, "external", Some(addr.to_string()), &dir).await.unwrap();
    assert_eq!((st.state.as_str(), st.enabled), ("ready", true), "{st:?}");
    assert!(tor::route().unwrap().is_some());
    assert!(!st.socks.unwrap().contains('@'));

    // off: direct again
    let st = m.set(false, "external", None, &dir).await.unwrap();
    assert_eq!(st.state, "off");
    assert!(tor::route().unwrap().is_none());
    drop(l);
}
