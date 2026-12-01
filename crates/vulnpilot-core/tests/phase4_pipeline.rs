//! The shared scan pipeline (what the CLI and the desktop app both run): progress events, Nuclei findings in
//! history and diffs, and graceful behaviour when Nuclei is missing or the scan is stopped.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use testtarget::{spawn, Mode, TestServer};
use vulnpilot_core::nuclei::{self, NucleiOptions};
use vulnpilot_core::pipeline::{run_scan, ScanOutcome, ScanRequest};
use vulnpilot_core::scanner::{Progress, ScanEvent};
use vulnpilot_core::scope::Scope;
use vulnpilot_core::Tier;

fn tmp(name: &str) -> PathBuf {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("vp-pipe-{name}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn request(srv: &TestServer, dir: &Path, active: bool, nuclei: Option<NucleiOptions>) -> ScanRequest {
    let scope = Scope::from_yaml_str(&format!(
        "rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {}\n    scheme: http\n    active_ok: true\n",
        srv.host()
    ))
    .unwrap();
    ScanRequest {
        scope,
        hosts: vec![],
        active,
        nuclei,
        db_path: dir.join("v.db"),
        audit_log: dir.join("audit.log"),
        threat_path: dir.join("threat-data.json"),
        token_path: dir.join("tokens.json"),
        system_proxy: false,
        stop: Arc::new(AtomicBool::new(false)),
    }
}

fn nuclei_opts() -> Option<NucleiOptions> {
    let o = NucleiOptions {
        templates_dir: Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("nuclei-templates")),
        extra_env: vec![("HOME".into(), tmp("nuclei-home").to_string_lossy().into_owned())],
        ..Default::default()
    };
    if nuclei::find_binary(&o).is_none() {
        eprintln!("SKIPPED (needs a real nuclei; set VULNPILOT_NUCLEI): {}", nuclei::INSTALL_HINT);
        return None;
    }
    Some(o)
}

fn collector() -> (Progress, Arc<Mutex<Vec<ScanEvent>>>) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let e2 = events.clone();
    (Arc::new(move |e| e2.lock().unwrap().push(e)), events)
}

fn run_sync(req: ScanRequest, p: Option<Progress>) -> ScanOutcome {
    tokio::runtime::Handle::current().block_on(async { run_scan(req, p).await.unwrap() })
}

#[tokio::test(flavor = "multi_thread")]
async fn progress_events_tell_the_whole_story_in_order() {
    let srv = spawn(Mode::Weak).await;
    let dir = tmp("events");
    let (p, events) = collector();
    let req = request(&srv, &dir, true, None);
    let out = tokio::task::spawn_blocking(move || run_sync(req, Some(p))).await.unwrap();

    let ev = events.lock().unwrap();
    let kinds: Vec<&str> = ev
        .iter()
        .map(|e| match e {
            ScanEvent::Started { .. } => "started",
            ScanEvent::HostStarted { .. } => "host_started",
            ScanEvent::CheckStarted { .. } => "check_started",
            ScanEvent::CheckFinished { .. } => "check_finished",
            ScanEvent::HostFinished { .. } => "host_finished",
            ScanEvent::Saved { .. } => "saved",
            ScanEvent::Finished { .. } => "finished",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds.first(), Some(&"started"));
    assert_eq!(kinds.last(), Some(&"finished"));
    assert!(kinds.contains(&"saved") && kinds.contains(&"host_started") && kinds.contains(&"host_finished"));
    // every check that started also finished, and active checks were announced
    let started: Vec<&String> = ev.iter().filter_map(|e| if let ScanEvent::CheckStarted { check, .. } = e { Some(check) } else { None }).collect();
    let finished = ev.iter().filter(|e| matches!(e, ScanEvent::CheckFinished { .. })).count();
    assert_eq!(started.len(), finished);
    for c in ["security-headers", "surface-map", "api-auth-missing", "verbose-errors", "auth-rate-limit", "default-cred-advisory"] {
        assert!(started.iter().any(|s| s.as_str() == c), "{c} was never announced: {started:?}");
    }
    assert!(matches!(ev.last(), Some(ScanEvent::Finished { stopped: false, critical, .. }) if *critical >= 1));
    assert!(out.scan_id.is_some() && out.history_error.is_none());
    assert!(out.report.findings().any(|f| f.tier == Tier::Active));
    // events serialize for the UI
    let json = serde_json::to_string(&ev[1]).unwrap();
    assert!(json.contains("\"type\":\"host_started\""), "{json}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_nuclei_is_a_skipped_check_with_an_install_hint_not_an_error() {
    let srv = spawn(Mode::Weak).await;
    let dir = tmp("nonuclei");
    let o = NucleiOptions { binary: Some(PathBuf::from("/definitely/not/nuclei")), ..Default::default() };
    let (p, events) = collector();
    let req = request(&srv, &dir, false, Some(o));
    let out = tokio::task::spawn_blocking(move || run_sync(req, Some(p))).await.unwrap();
    let host = &out.report.hosts[0];
    assert!(host.skipped_checks.iter().any(|s| s.starts_with("nuclei (") && s.contains("brew install nuclei")), "{:?}", host.skipped_checks);
    assert!(host.errors.is_empty(), "{:?}", host.errors);
    assert!(!host.checks_completed.contains(&"nuclei".to_string()));
    assert!(events.lock().unwrap().iter().any(|e| matches!(e, ScanEvent::NucleiSkipped { .. })));
    assert!(!out.incomplete, "an optional tool being absent does not make the scan incomplete");
}

#[tokio::test(flavor = "multi_thread")]
async fn nuclei_findings_flow_into_history_and_a_fix_resolves_them() {
    let Some(o) = nuclei_opts() else { return };
    let srv = spawn(Mode::Weak).await;
    let dir = tmp("nuclei-history");

    let req = request(&srv, &dir, false, Some(o.clone()));
    let first = tokio::task::spawn_blocking(move || run_sync(req, None)).await.unwrap();
    let host = &first.report.hosts[0];
    assert!(host.checks_completed.contains(&"nuclei".to_string()), "{:?} {:?}", host.checks_completed, host.errors);
    assert!(host.notes.iter().any(|n| n.contains("request(s) sent through the scope proxy")), "{:?}", host.notes);
    let nf: Vec<_> = host.findings.iter().filter(|f| f.check_id == "nuclei").collect();
    assert!(nf.iter().any(|f| f.endpoint == "/debug.log [vp-debug-log]"), "{:#?}", nf.iter().map(|f| &f.endpoint).collect::<Vec<_>>());
    let cve_finding = nf.iter().find(|f| f.endpoint.contains("vp-debug-log")).unwrap();
    assert_eq!(cve_finding.cve.as_deref(), Some("CVE-2099-4242"));
    assert!(cve_finding.score > 0.0, "nuclei findings are scored like any other");

    // unchanged rescan: not new, keeps its age
    let req = request(&srv, &dir, false, Some(o.clone()));
    let second = tokio::task::spawn_blocking(move || run_sync(req, None)).await.unwrap();
    let d = second.diff.as_ref().unwrap();
    assert!(d.new_findings().iter().all(|f| f.check_id != "nuclei"), "nuclei findings must not be new on an identical rescan");
    assert!(d.still_open_findings().iter().any(|f| f.check_id == "nuclei"));

    // the team fixes it: nuclei completed, so its finding is proven resolved
    srv.set_mode(Mode::Hardened);
    let req = request(&srv, &dir, false, Some(o));
    let third = tokio::task::spawn_blocking(move || run_sync(req, None)).await.unwrap();
    let d = third.diff.as_ref().unwrap();
    assert!(d.resolved_findings().iter().any(|f| f.check_id == "nuclei" && f.endpoint.contains("vp-debug-log")), "{:?}", d.resolved_findings().iter().map(|f| &f.endpoint).collect::<Vec<_>>());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_scan_is_incomplete_and_resolves_nothing() {
    let srv = spawn(Mode::Weak).await;
    let dir = tmp("stopped");
    // first a normal scan to have history
    let req = request(&srv, &dir, false, None);
    tokio::task::spawn_blocking(move || run_sync(req, None)).await.unwrap();
    // then one that is stopped before it starts
    let mut req = request(&srv, &dir, false, None);
    req.stop = Arc::new(AtomicBool::new(true));
    let out = tokio::task::spawn_blocking(move || run_sync(req, None)).await.unwrap();
    assert!(out.stopped && out.incomplete);
    assert!(out.diff.as_ref().map(|d| d.resolved_findings().is_empty()).unwrap_or(true), "a stopped scan must not mark anything fixed");
}

#[tokio::test(flavor = "multi_thread")]
async fn hosts_must_be_in_scope_and_the_selection_is_honoured() {
    let srv = spawn(Mode::Weak).await;
    let dir = tmp("select");
    let mut req = request(&srv, &dir, false, None);
    req.hosts = vec!["not-in-scope.example".into()];
    let err = run_scan(req, None).await.err().expect("must refuse").to_string();
    assert!(err.contains("refusing to scan"), "{err}");
}
