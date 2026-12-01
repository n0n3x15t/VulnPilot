//! Phase 2 end to end: history, diffs and alerts, using real scans of the local `testtarget`
//! whose behavior is flipped between scans (as if the team fixed things, or they regressed).

use std::path::PathBuf;

use testtarget::{fake_stripe_key, spawn, spawn_webhook, Mode, TestServer, DB_PASSWORD};
use time::OffsetDateTime;
use vulnpilot_core::alert::{self, build_scan_alert, AlertConfig, AlertSink, SlackSink};
use vulnpilot_core::client::{ClientOptions, ScopedClient};
use vulnpilot_core::report::ScanReport;
use vulnpilot_core::scanner::{now, Scanner};
use vulnpilot_core::scope::Scope;
use vulnpilot_core::store::{SavedScan, Store};
use vulnpilot_core::threat::{KevInfo, ThreatData};
use vulnpilot_core::{scoring, Severity};

fn scope_for(host: &str) -> Scope {
    Scope::from_yaml_str(&format!(
        "rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {host}\n    scheme: http\n    exposure: internet\n    data_sensitivity: medium\n"
    ))
    .unwrap()
}

fn audit() -> PathBuf {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    std::env::temp_dir().join(format!("vp-p2-{}-{n}.log", std::process::id()))
}

/// One full pipeline run, exactly like the CLI: scan, score, record. Returns the (aged) report too.
async fn run(store: &mut Store, scope: &Scope, threat: &ThreatData) -> (ScanReport, SavedScan) {
    let client = ScopedClient::new(scope.clone(), ClientOptions { audit_log: Some(audit()), ..Default::default() }).unwrap();
    let started = now();
    let mut results = vec![Scanner::new(client, false).with_threat(std::sync::Arc::new(threat.clone())).scan_host(&scope.hosts[0]).await];
    let note = scoring::score_hosts(scope, threat, &mut results);
    let mut rep = ScanReport::new("passive", started, results, vec![]).with_scoring_note(note);
    let saved = store.save_scan(&mut rep, scope).unwrap();
    (rep, saved)
}

fn count(r: &ScanReport) -> usize {
    r.findings().count()
}

#[tokio::test]
async fn fixing_things_shows_up_as_resolved_and_a_regression_is_new_again() {
    let srv = spawn(Mode::Weak).await;
    let scope = scope_for(&srv.host());
    let mut store = Store::open_in_memory().unwrap();
    let threat = ThreatData::seed();

    // scan 1: first ever scan of this host => baseline, everything new
    let (r1, s1) = run(&mut store, &scope, &threat).await;
    assert!(count(&r1) >= 15, "expected the weak target's findings, got {}", count(&r1));
    assert!(s1.diff.hosts[0].first_scan);
    assert_eq!(s1.diff.new_findings().len(), count(&r1));
    let first_age = r1.findings().next().unwrap().first_seen;

    // scan 2: nothing changed => nothing new, nothing resolved, same ages
    let (r2, s2) = run(&mut store, &scope, &threat).await;
    assert!(s2.diff.new_findings().is_empty(), "{:#?}", s2.diff.new_findings().iter().map(|f| &f.title).collect::<Vec<_>>());
    assert!(s2.diff.resolved_findings().is_empty());
    assert_eq!(s2.diff.still_open_findings().len(), count(&r1));
    assert!(!s2.diff.hosts[0].first_scan);
    assert_eq!(r2.findings().find(|f| f.key() == r1.findings().next().unwrap().key()).unwrap().first_seen, first_age, "age is carried");

    // the team fixes everything
    srv.set_mode(Mode::Hardened);
    let (r3, s3) = run(&mut store, &scope, &threat).await;
    assert_eq!(count(&r3), 0);
    assert_eq!(s3.diff.resolved_findings().len(), count(&r1), "every earlier finding is proven fixed");
    assert!(s3.diff.new_findings().is_empty());
    assert!(s3.diff.hosts[0].unverified.is_empty(), "all checks completed, so nothing is merely unverified");

    // ...and it regresses
    srv.set_mode(Mode::Weak);
    let (r4, s4) = run(&mut store, &scope, &threat).await;
    assert_eq!(s4.diff.new_findings().len(), count(&r4), "a regression is new, not 'still open'");
    assert!(r4.findings().all(|f| f.first_seen > first_age), "regressed findings get a fresh age");

    // history lists all four, and a stored diff recomputes identically
    let scans = store.list_scans(10, Some(&srv.host())).unwrap();
    assert_eq!(scans.len(), 4);
    assert_eq!(scans[0].id, s4.id);
    let again = store.diff_scan(s3.id).unwrap();
    assert_eq!(again.resolved_findings().len(), s3.diff.resolved_findings().len());
}

#[tokio::test]
async fn an_unreachable_host_fixes_nothing() {
    let srv = spawn(Mode::Weak).await;
    let host = srv.host();
    let scope = scope_for(&host);
    let mut store = Store::open_in_memory().unwrap();
    let threat = ThreatData::seed();

    let (r1, _) = run(&mut store, &scope, &threat).await;
    let findings_before = count(&r1);
    assert!(findings_before > 0);

    drop(srv); // the server disappears
    let (r2, s2) = run(&mut store, &scope, &threat).await;
    assert!(!r2.hosts[0].reachable);
    assert!(!s2.diff.hosts[0].assessed);
    assert!(s2.diff.resolved_findings().is_empty(), "'could not look' must never read as 'fixed'");
    assert!(s2.diff.new_findings().is_empty());
    assert_eq!(s2.diff.not_assessed(), vec![host.as_str()]);
}

#[tokio::test]
async fn becoming_kev_between_scans_is_an_escalation_and_an_urgent_alert() {
    let srv = spawn(Mode::Weak).await;
    let scope = scope_for(&srv.host());
    let mut store = Store::open_in_memory().unwrap();

    let (_, _) = run(&mut store, &scope, &ThreatData::seed()).await;

    // CISA adds CVE-2021-41773 to KEV; same target, same severity
    let mut with_kev = ThreatData::seed();
    with_kev.kev.insert("CVE-2021-41773".into(), KevInfo { due_date: Some("2026-12-15".into()), ..Default::default() });
    let (rep, saved) = run(&mut store, &scope, &with_kev).await;

    let esc = saved.diff.escalations();
    assert_eq!(esc.len(), 1, "{:#?}", saved.diff.new_findings().iter().map(|f| &f.title).collect::<Vec<_>>());
    assert_eq!(esc[0].finding.cve.as_deref(), Some("CVE-2021-41773"));
    assert!(esc[0].became_kev);
    assert!(saved.diff.new_findings().is_empty());

    let msg = build_scan_alert(&rep, &saved.diff, Severity::Critical).expect("KEV always alerts, whatever the minimum severity");
    assert!(msg.urgent && msg.headline.starts_with("FIX ASAP"), "{}", msg.headline);
    assert_eq!(msg.lines.len(), 1);
}

#[tokio::test]
async fn alerts_fire_for_new_findings_only_and_reach_the_webhook_safely() {
    let srv = spawn(Mode::Weak).await;
    let hook = spawn_webhook().await;
    let scope = scope_for(&srv.host());
    let mut store = Store::open_in_memory().unwrap();
    let threat = ThreatData::seed();
    let sink = SlackSink::new(&hook.url("/hook")).unwrap();

    // first scan: baseline alert
    let (rep, saved) = run(&mut store, &scope, &threat).await;
    let msg = build_scan_alert(&rep, &saved.diff, Severity::Low).expect("new findings alert");
    assert!(msg.headline.contains("baseline"), "{}", msg.headline);
    sink.send(&msg).await.unwrap();
    assert_eq!(hook.bodies().len(), 1);
    let body = hook.bodies()[0].clone();

    let v: serde_json::Value = serde_json::from_str(&body).expect("valid JSON payload");
    assert_eq!(v["blocks"][0]["type"], "header");
    assert!(v["blocks"][1]["text"]["text"].as_str().unwrap().contains("Critical"));
    // nothing sensitive leaves the machine: no evidence, no secrets, no snippets
    for secret in [DB_PASSWORD, &fake_stripe_key(), "hunter2", "DB_PASSWORD present"] {
        assert!(!body.contains(secret), "alert leaked {secret:?}");
    }

    // identical rescan: nothing new => no alert at all
    let (rep2, saved2) = run(&mut store, &scope, &threat).await;
    assert!(build_scan_alert(&rep2, &saved2.diff, Severity::Low).is_none());

    // fix everything, then regress: the regression alerts again
    srv.set_mode(Mode::Hardened);
    let (rep3, saved3) = run(&mut store, &scope, &threat).await;
    assert!(build_scan_alert(&rep3, &saved3.diff, Severity::Low).is_none(), "resolved findings never alert");
    srv.set_mode(Mode::Weak);
    let (rep4, saved4) = run(&mut store, &scope, &threat).await;
    assert!(build_scan_alert(&rep4, &saved4.diff, Severity::Low).is_some());
}

#[tokio::test]
async fn a_failing_webhook_errors_without_leaking_the_url() {
    let hook = spawn_webhook().await;
    let url = hook.url("/fail");
    let sink = SlackSink::new(&url).unwrap();
    let err = sink.send(&vulnpilot_core::alert::AlertMessage::test()).await.unwrap_err().to_string();
    assert!(err.contains("HTTP 500"), "{err}");
    assert!(!err.contains(&url) && !err.contains("127.0.0.1"), "error leaked the webhook URL: {err}");

    // dispatch reports the failure per sink instead of panicking or aborting the scan
    let sinks: Vec<Box<dyn AlertSink>> = vec![Box::new(SlackSink::new(&url).unwrap()), Box::new(SlackSink::new(&hook.url("/hook")).unwrap())];
    let results = alert::dispatch(&sinks, &vulnpilot_core::alert::AlertMessage::test()).await;
    assert!(results[0].1.is_err() && results[1].1.is_ok(), "one failing sink must not stop the next");
    assert_eq!(hook.bodies().len(), 1);

    // unreachable webhook: also no URL in the message
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let e = SlackSink::new(&format!("http://127.0.0.1:{dead}/secret-path")).unwrap().send(&vulnpilot_core::alert::AlertMessage::test()).await.unwrap_err().to_string();
    assert!(!e.contains("secret-path") && !e.contains(&dead.to_string()), "{e}");
}

#[tokio::test]
async fn stored_report_re_renders_with_true_ages_and_no_secrets() {
    let srv: TestServer = spawn(Mode::Weak).await;
    let scope = scope_for(&srv.host());
    let mut store = Store::open_in_memory().unwrap();
    let threat = ThreatData::seed();
    let (r1, s1) = run(&mut store, &scope, &threat).await;
    let (_, s2) = run(&mut store, &scope, &threat).await;

    let stored = store.load_report(s1.id).unwrap();
    assert_eq!(stored.findings().count(), r1.findings().count());
    let html = vulnpilot_core::render::to_html(&store.load_report(s2.id).unwrap()).unwrap();
    assert!(html.contains("Findings index") && html.contains("VP-001"));
    assert!(!html.contains(DB_PASSWORD) && !html.contains(&fake_stripe_key()));
    assert!(store.load_report(9999).is_err());
}

#[test]
fn alert_config_defaults_are_safe() {
    let c = AlertConfig::disabled();
    assert!(c.slack_webhook.is_none());
    assert_eq!(c.min_severity, Severity::Low);
    let _ = OffsetDateTime::now_utc();
}
