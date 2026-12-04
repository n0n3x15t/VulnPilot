//! Recon tools end to end against the local test target: read-only, scoped, audit-logged.

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use testtarget::{spawn, Mode};
use vulnpilot_core::dns::Dns;
use vulnpilot_core::pipeline::{run_recon, ReconRequest};
use vulnpilot_core::recon::Tool;
use vulnpilot_core::scope::Scope;

struct FakeDns;
#[async_trait]
impl Dns for FakeDns {
    async fn txt(&self, name: &str) -> anyhow::Result<Vec<String>> {
        Ok(if name.starts_with("_dmarc.") { vec!["v=DMARC1; p=reject".into()] } else { vec!["v=spf1 -all".into()] })
    }
    async fn ips(&self, _: &str) -> anyhow::Result<Vec<IpAddr>> {
        Ok(vec!["192.0.2.7".parse().unwrap()])
    }
    async fn records(&self, _: &str, t: &str) -> anyhow::Result<Vec<String>> {
        Ok(if t == "MX" { vec!["10 mail.example.invalid.".into()] } else { vec![] })
    }
}

fn log_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("vp-recon-{}-{}.log", std::process::id(), rand_suffix()))
}
fn rand_suffix() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
}

fn req(scope: Scope, host: &str, tools: Vec<Tool>, log: &std::path::Path) -> ReconRequest {
    ReconRequest {
        scope,
        host: host.into(),
        tools,
        audit_log: log.to_path_buf(),
        token_path: std::env::temp_dir().join("vp-recon-no-tokens.json"),
        system_proxy: false,
        script_baseline: None,
        stop: Default::default(),
        resolver: Some(Arc::new(FakeDns)),
    }
}

#[tokio::test]
async fn recon_reports_dns_http_files_and_methods_with_only_read_requests() {
    let srv = spawn(Mode::Weak).await;
    let scope = Scope::from_yaml_str(&format!("rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {}\n    scheme: http\n", srv.host())).unwrap();
    let log = log_path();
    // the CORS probe sends its own Origin-bearing GETs to `/`, so it is exercised in its own test below
    let tools: Vec<Tool> = Tool::ALL.into_iter().filter(|t| *t != Tool::Cors).collect();
    let r = run_recon(req(scope, &srv.host(), tools, &log)).await.unwrap();

    let d = r.dns.expect("dns");
    assert_eq!(d.addresses, vec!["192.0.2.7"]);
    assert_eq!(d.mx, vec!["10 mail.example.invalid."]);
    assert_eq!(d.spf.as_deref(), Some("v=spf1 -all"));
    assert!(d.dmarc.unwrap().contains("p=reject"));

    // the deeper tools reuse the one home-page response: graded headers, a page map, and (http) no certificate
    let hd = r.headers.expect("headers");
    assert!(!hd.grade.is_empty() && hd.checks.iter().any(|c| c.name == "content-security-policy"));
    let pg = r.page.expect("page");
    assert!(pg.internal_links + pg.scripts.len() + pg.forms.len() > 0 || pg.external_hosts.is_empty());
    let tls = r.tls.expect("tls");
    assert!(tls.errors.iter().any(|e| e.contains("plain http")), "{:?}", tls.errors);
    let h = r.http.expect("http");
    assert_eq!(h.status, Some(200));
    assert!(h.chain.len() == 1 && h.final_url.is_some());
    assert_eq!(r.files.len(), 5, "robots, sitemap, security.txt, humans.txt, openid-configuration");
    assert!(r.methods.is_some());

    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("DNS-MX") && text.contains("recon"));
    assert!(!text.contains(" POST ") && !text.contains(" PUT ") && !text.contains(" DELETE "), "recon is read-only:\n{text}");
    assert!(srv.posts().is_empty());
    let home_gets = text.lines().filter(|l| l.contains(" GET ") && l.contains(" / ") && l.contains("recon")).count();
    assert_eq!(home_gets, 1, "http, tls, headers and page share one request for the home page:\n{text}");
}

#[tokio::test]
async fn an_off_scope_redirect_is_shown_in_the_chain_but_never_followed() {
    let srv = spawn(Mode::Weak).await;
    // scope a host whose home page is on the target, but probe the redirecting path as the base
    let scope = Scope::from_yaml_str(&format!("rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {}\n    scheme: http\n", srv.host())).unwrap();
    let client = vulnpilot_core::client::ScopedClient::new(scope.clone(), Default::default()).unwrap();
    let mut entry = scope.hosts[0].clone();
    entry.host = srv.host();
    // /redir-offscope on the weak target redirects to a host that is not in scope
    let url = entry.base_url().join("/redir-offscope").unwrap();
    let res = client.send_no_follow(reqwest::Method::GET, &url, "recon", &[], None, None).await.unwrap();
    assert!((300..400).contains(&res.status), "the target should redirect");
    let loc = res.header("location").unwrap().to_string();
    let next = url.join(&loc).unwrap();
    assert!(client.get(&next, "recon").await.is_err(), "the off-scope hop must be refused: {next}");
}

#[tokio::test]
async fn recon_refuses_unknown_hosts_and_missing_ownership_proof() {
    let scope = Scope::from_yaml_str("hosts:\n  - host: a.example.invalid\n    scheme: https\n").unwrap(); // proof required by default
    let log = log_path();
    let e = run_recon(req(scope.clone(), "other.example.invalid", vec![Tool::Http], &log)).await.unwrap_err();
    assert!(e.to_string().contains("not in the scope file"), "{e}");
    let e = run_recon(req(scope, "a.example.invalid", vec![Tool::Http], &log)).await.unwrap_err();
    assert!(e.to_string().contains("ownership"), "{e}");
    assert!(!log.exists() || std::fs::read_to_string(&log).unwrap().is_empty(), "nothing may be sent before the gate passes");
}

#[tokio::test]
async fn a_stopped_recon_sends_nothing_more() {
    let srv = spawn(Mode::Weak).await;
    let scope = Scope::from_yaml_str(&format!("rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {}\n    scheme: http\n", srv.host())).unwrap();
    let log = log_path();
    let rq = req(scope, &srv.host(), vec![Tool::Http, Tool::Files, Tool::Methods], &log);
    rq.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let r = run_recon(rq).await.unwrap();
    assert!(r.stopped && r.files.is_empty() && r.methods.is_none());
}

#[tokio::test]
async fn cors_probe_flags_a_server_that_trusts_look_alike_origins_and_favicon_reports_missing_icons() {
    let srv = spawn(Mode::Weak).await;
    let scope = Scope::from_yaml_str(&format!("rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {}\n    scheme: http\n", srv.host())).unwrap();
    let log = log_path();
    let r = run_recon(req(scope, &srv.host(), vec![Tool::Cors, Tool::Favicon], &log)).await.unwrap();

    let c = r.cors.expect("cors");
    // http-site: no downgrade probe, so 4 origins x 2 paths
    assert_eq!(c.rows.len(), 8, "{:?}", c.rows.iter().map(|x| (&x.path, &x.kind)).collect::<Vec<_>>());
    assert!(c.rows.iter().any(|x| x.kind == "null" && x.verdict == "reflected" && x.credentials));
    assert!(r.findings.iter().any(|f| f.title.contains("null origin")), "{:?}", r.findings.iter().map(|f| &f.title).collect::<Vec<_>>());
    assert!(r.findings.iter().any(|f| f.title.contains("bypassed")));

    let fav = r.favicon.expect("favicon");
    assert!(!fav.found && fav.mmh3.is_none() && fav.note.is_some(), "{fav:?}");

    let text = std::fs::read_to_string(&log).unwrap();
    assert!(!text.contains(" POST ") && !text.contains(" PUT ") && !text.contains(" DELETE "), "read-only:\n{text}");
}

#[tokio::test]
async fn stack_detection_reads_the_home_response_and_sends_no_extra_request() {
    let srv = spawn(Mode::Weak).await;
    let scope = Scope::from_yaml_str(&format!("rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {}\n    scheme: http\n", srv.host())).unwrap();
    let log = log_path();
    let r = run_recon(req(scope, &srv.host(), vec![Tool::Stack], &log)).await.unwrap();
    let st = r.stack.expect("stack report");
    assert_eq!(st.host, srv.host());
    assert!(!st.techs.is_empty(), "the weak test target announces its software: {st:?}");
    assert!(st.techs.iter().all(|t| !t.evidence.is_empty()), "every detection carries its proof");
    // the only request recon sent is the home-page walk; stack itself added none (DNS goes through the fake resolver)
    let sent = std::fs::read_to_string(&log).unwrap().lines().filter(|l| l.contains("GET")).count();
    assert_eq!(sent, 1, "stack must reuse the home response");
}
