//! End-to-end: run the real scanner against the local `testtarget` and assert findings, redaction,
//! scope enforcement and the audit log. No real site is ever contacted.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use testtarget::{spawn, Mode, TestServer, DB_PASSWORD};
use vulnpilot_core::client::{ClientError, ClientOptions, ScopedClient};
use vulnpilot_core::report::ScanReport;
use vulnpilot_core::scanner::{now, Scanner};
use vulnpilot_core::scope::Scope;
use vulnpilot_core::Severity;

fn scope_for(srv: &TestServer) -> Scope {
    Scope::from_yaml_str(&format!(
        "rate_limit_per_sec: 200\nmax_concurrency: 4\nrequire_ownership_proof: false\nhosts:\n  - host: {}\n    scheme: http\n    exposure: internal\n    data_sensitivity: low\n    active_ok: false\n",
        srv.host()
    ))
    .unwrap()
}

fn audit_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("vp-it-{}-{}-{}.log", name, std::process::id(), rand_suffix()))
}

fn rand_suffix() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
}

async fn scan(srv: &TestServer, audit: &Path) -> ScanReport {
    let scope = scope_for(srv);
    let host = scope.hosts[0].clone();
    let client = ScopedClient::new(scope, ClientOptions { audit_log: Some(audit.to_path_buf()), ..Default::default() }).unwrap();
    let started = now();
    let res = Scanner::new(client, false).scan_host(&host).await;
    ScanReport::new("passive", started, vec![res], vec![])
}

#[tokio::test]
async fn weak_target_yields_the_expected_findings() {
    let srv = spawn(Mode::Weak).await;
    let audit = audit_path("weak");
    let rep = scan(&srv, &audit).await;
    let host = &rep.hosts[0];
    assert!(host.reachable, "{:?}", host.errors);
    assert!(host.errors.is_empty(), "checks reported problems: {:?}", host.errors);

    let by = |check: &str| -> Vec<&vulnpilot_core::Finding> { host.findings.iter().filter(|f| f.check_id == check).collect() };

    // security-headers: one finding, Medium (CSP + frame protection missing)
    let sh = by("security-headers");
    assert_eq!(sh.len(), 1);
    assert_eq!(sh[0].severity, Severity::Medium);
    assert!(sh[0].evidence.note.contains("Content-Security-Policy"));
    assert!(sh[0].remediation.contains("Content-Security-Policy:"));

    // cors: reflected origin + credentials, High, on every probed path
    let cors = by("cors-wildcard-credentials");
    assert!(!cors.is_empty());
    assert!(cors.iter().all(|f| f.severity == Severity::High));
    assert!(cors.iter().any(|f| f.endpoint == "/"));

    // exposed-files
    let ex = by("exposed-files");
    let ep = |p: &str| ex.iter().find(|f| f.endpoint == p).unwrap_or_else(|| panic!("no exposed-files finding for {p}: {:?}", ex.iter().map(|f| &f.endpoint).collect::<Vec<_>>()));
    assert_eq!(ep("/.env").severity, Severity::Critical, "secrets => Critical");
    assert!(ep("/.env").evidence.note.contains("DB_PASSWORD present (len 16)"));
    assert_eq!(ep("/debug.log").severity, Severity::Medium);
    assert_eq!(ep("/static/app.js.map").severity, Severity::Medium, "source map discovered from <script src>");
    assert_eq!(ep("/openapi.json").severity, Severity::Medium);
    assert_eq!(ep("/api/health").severity, Severity::Medium);
    // things the target does not serve must not be reported
    for absent in ["/.git/config", "/wp-config.php.bak", "/server-status"] {
        assert!(ex.iter().all(|f| f.endpoint != absent), "false positive on {absent}");
    }

    assert!(rep.has_blocking());
    // `.env` with secrets, plus CVE-2021-42013 on Apache/2.4.49 from the Phase 1 fingerprint check
    assert_eq!(rep.count(Severity::Critical), 2);
}

#[tokio::test]
async fn secrets_never_appear_in_the_report() {
    let srv = spawn(Mode::Weak).await;
    let rep = scan(&srv, &audit_path("redact")).await;
    let json = rep.to_json().unwrap();
    assert!(!json.contains(DB_PASSWORD), "report leaked the secret value");
    assert!(!json.contains("hunter2"), "report leaked part of the secret value");
    // but it does say that a secret exists
    assert!(json.contains("DB_PASSWORD present"));
}

#[tokio::test]
async fn hardened_target_has_no_findings() {
    let srv = spawn(Mode::Hardened).await;
    let rep = scan(&srv, &audit_path("hard")).await;
    let host = &rep.hosts[0];
    assert!(host.reachable);
    assert!(host.errors.is_empty(), "{:?}", host.errors);
    assert!(host.findings.is_empty(), "unexpected findings: {:#?}", host.findings);
    assert!(!rep.has_blocking());
}

#[tokio::test]
async fn audit_log_records_every_request_with_check_id() {
    let srv = spawn(Mode::Weak).await;
    let audit = audit_path("audit");
    let _ = scan(&srv, &audit).await;
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(log.lines().count() > 10);
    for line in log.lines() {
        assert!(line.contains(" check="), "{line}");
        assert!(line.contains(" GET "), "only GETs expected in a passive scan: {line}");
    }
    assert!(log.contains("check=security-headers"));
    assert!(log.contains("check=cors-wildcard-credentials"));
    assert!(log.contains("check=exposed-files"));
    assert!(log.contains("/.env"));
    // query strings are never logged
    assert!(!log.contains('?'));
}

#[tokio::test]
async fn passive_scan_never_sends_a_non_get_and_never_leaves_scope() {
    let srv = spawn(Mode::Weak).await;
    let audit = audit_path("scope");
    let _ = scan(&srv, &audit).await;
    let log = std::fs::read_to_string(&audit).unwrap();
    let hosts: HashSet<&str> = log.lines().filter_map(|l| l.split(' ').nth(2)).collect();
    assert_eq!(hosts, HashSet::from([srv.host().as_str()]), "the scan touched hosts outside scope: {hosts:?}");
    // the third-party <script src> on the homepage was never requested
    assert!(!log.contains("cdn.other.invalid"));
    assert!(!log.contains("BLOCKED"));
}

#[tokio::test]
async fn off_scope_redirect_is_not_followed_and_is_logged() {
    let srv = spawn(Mode::Weak).await;
    let audit = audit_path("redir");
    let scope = scope_for(&srv);
    let client = ScopedClient::new(scope, ClientOptions { audit_log: Some(audit.clone()), ..Default::default() }).unwrap();
    let url = url::Url::parse(&srv.url("/redir-offscope")).unwrap();
    let r = client.get(&url, "it").await.unwrap();
    assert_eq!(r.status, 302, "the 3xx is returned, not followed");
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(log.contains("evil.invalid") && log.contains("BLOCKED:redirect-out-of-scope"), "{log}");
    assert_eq!(log.lines().filter(|l| l.contains(" -> 302")).count(), 1);
}

#[tokio::test]
async fn direct_off_scope_request_is_blocked_even_for_localhost_other_port() {
    let srv = spawn(Mode::Weak).await;
    let other = spawn(Mode::Weak).await; // a second live server, NOT in scope
    let client = ScopedClient::new(scope_for(&srv), ClientOptions::default()).unwrap();
    let url = url::Url::parse(&other.url("/.env")).unwrap();
    let err = client.get(&url, "it").await.unwrap_err();
    assert!(matches!(err, ClientError::OutOfScope(_)), "{err}");
}

#[tokio::test]
async fn unreachable_host_is_reported_unreachable_not_clean() {
    // Reserve a port, then free it so nothing listens there.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let scope = Scope::from_yaml_str(&format!(
        "rate_limit_per_sec: 100\nrequire_ownership_proof: false\nhosts:\n  - host: 127.0.0.1:{port}\n    scheme: http\n"
    ))
    .unwrap();
    let host = scope.hosts[0].clone();
    let client = ScopedClient::new(scope, ClientOptions::default()).unwrap();
    let res = Scanner::new(client, false).scan_host(&host).await;
    assert!(!res.reachable);
    assert!(res.findings.is_empty());
    assert!(!res.errors.is_empty());
}
