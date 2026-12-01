//! Active-tier checks and the manual-review checklist, end to end against the local `testtarget`.
//! The point is as much what is NOT sent as what is found: no POST in passive mode, no login attempt ever,
//! nothing without BOTH `--active` and the host's `active_ok`.

use std::path::PathBuf;

use testtarget::{spawn, Mode, TestServer};
use vulnpilot_core::client::{ClientOptions, ScopedClient};
use vulnpilot_core::scanner::{HostResult, Scanner};
use vulnpilot_core::scope::Scope;
use vulnpilot_core::{Finding, Severity, Tier};

fn audit() -> PathBuf {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    std::env::temp_dir().join(format!("vp-p4-{}-{n}.log", std::process::id()))
}

async fn scan(srv: &TestServer, active_flag: bool, active_ok: bool) -> (HostResult, String) {
    let scope = Scope::from_yaml_str(&format!(
        "rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {}\n    scheme: http\n    active_ok: {active_ok}\n",
        srv.host()
    ))
    .unwrap();
    let log = audit();
    let client = ScopedClient::new(scope.clone(), ClientOptions { audit_log: Some(log.clone()), active_enabled: active_flag, ..Default::default() }).unwrap();
    let res = Scanner::new(client, active_flag).scan_host(&scope.hosts[0]).await;
    (res, std::fs::read_to_string(&log).unwrap())
}

fn by<'a>(r: &'a HostResult, check: &str) -> Vec<&'a Finding> {
    r.findings.iter().filter(|f| f.check_id == check).collect()
}

const ACTIVE: [&str; 4] = ["api-auth-missing", "verbose-errors", "auth-rate-limit", "default-cred-advisory"];

#[tokio::test]
async fn passive_scans_send_no_post_run_no_active_check_and_say_so() {
    let srv = spawn(Mode::Weak).await;
    let (res, log) = scan(&srv, false, true).await; // active_ok is true, but --active was not passed
    assert!(srv.posts().is_empty(), "a passive scan must never POST: {:?}", srv.posts());
    assert!(!log.contains(" POST "));
    for id in ACTIVE {
        assert!(by(&res, id).is_empty(), "{id} ran without --active");
        assert!(res.skipped_checks.iter().any(|s| s.starts_with(id) && s.contains("--active")), "{id} not reported as skipped: {:?}", res.skipped_checks);
        assert!(!res.checks_completed.contains(&id.to_string()), "a skipped check must not count as completed (it could 'resolve' findings)");
    }
    assert!(res.findings.iter().all(|f| f.tier == Tier::Passive));
}

#[tokio::test]
async fn the_flag_alone_is_not_enough_the_host_must_opt_in_too() {
    let srv = spawn(Mode::Weak).await;
    let (res, log) = scan(&srv, true, false).await; // --active, but active_ok: false
    assert!(srv.posts().is_empty() && !log.contains(" POST "));
    for id in ACTIVE {
        assert!(by(&res, id).is_empty());
        assert!(res.skipped_checks.iter().any(|s| s.starts_with(id)), "{id}");
    }
}

#[tokio::test]
async fn active_checks_find_the_weak_targets_problems_without_leaking_or_logging_in() {
    let srv = spawn(Mode::Weak).await;
    let (res, log) = scan(&srv, true, true).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    for id in ACTIVE {
        assert!(res.checks_completed.contains(&id.to_string()), "{id} should have completed: {:?}", res.checks_completed);
    }

    // api-auth-missing: anonymous list of records; field names and a count, never values
    let api = by(&res, "api-auth-missing");
    assert_eq!(api.len(), 1, "{api:#?}");
    assert_eq!((api[0].severity, api[0].endpoint.as_str(), api[0].tier), (Severity::High, "/api/contacts", Tier::Active));
    assert!(api[0].evidence.note.contains("2 record(s)") && api[0].evidence.note.contains("email"));
    let all = serde_json::to_string(&res.findings).unwrap();
    assert!(!all.contains("ada@example.invalid") && !all.contains("Ada"), "record VALUES must never appear in a finding");

    // verbose-errors: a malformed GET AND the one malformed POST to the contact form
    let ve = by(&res, "verbose-errors");
    assert!(ve.iter().any(|f| f.evidence.request.starts_with("GET") && f.endpoint.starts_with("/search")), "{ve:#?}");
    let post = ve.iter().find(|f| f.evidence.request.starts_with("POST")).expect("the contact-form POST probe");
    assert_eq!(post.endpoint, "/contact/send");
    assert!(post.evidence.request.contains("deliberately malformed"));
    assert_eq!(post.severity, Severity::High, "secrets in the error output");
    assert!(post.evidence.note.contains("SECRET_KEY present (len"), "{}", post.evidence.note);
    assert!(!all.contains("s3cr3tpw") && !all.contains("abcdef0123456789abcdef"), "secret values from the error page must be redacted");

    // auth-rate-limit: the (unthrottled) login page, honestly caveated
    let rl = by(&res, "auth-rate-limit");
    assert_eq!(rl.len(), 1);
    assert_eq!((rl[0].severity, rl[0].endpoint.as_str()), (Severity::Medium, "/login"));
    assert!(rl[0].title.contains("low confidence") && rl[0].evidence.note.contains("never submits credentials"));

    // default-cred-advisory: the Tomcat-style panel, as ADVICE
    let dc = by(&res, "default-cred-advisory");
    assert_eq!(dc.len(), 1, "{dc:#?}");
    assert!(dc[0].title.contains("Apache Tomcat Manager") && dc[0].evidence.note.contains("does NOT try any login"));
    assert!(dc[0].evidence.note.contains("tomcat/tomcat"), "documented defaults are listed for a human to verify");

    // what was POSTed: exactly one malformed submission to the contact form. NEVER the login form.
    assert_eq!(srv.posts(), vec!["/contact/send".to_string()], "only the contact-form probe may POST");
    assert!(!log.lines().any(|l| l.contains(" POST ") && (l.contains("/login") || l.contains("/manager"))), "never a POST to an auth or admin path:\n{log}");
    // the Tomcat manager was only ever GET-ed, with no credentials
    assert!(log.lines().filter(|l| l.contains("/manager/html")).all(|l| l.contains(" GET ")));
}

#[tokio::test]
async fn a_site_that_throttles_its_login_page_is_not_flagged() {
    let srv = spawn(Mode::LoginThrottled).await;
    let (res, _) = scan(&srv, true, true).await;
    assert!(by(&res, "auth-rate-limit").is_empty(), "{:#?}", by(&res, "auth-rate-limit"));
    assert!(res.checks_completed.contains(&"auth-rate-limit".to_string()));
}

#[tokio::test]
async fn a_hardened_site_is_clean_under_active_scanning_too() {
    let srv = spawn(Mode::Hardened).await;
    let (res, log) = scan(&srv, true, true).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert!(res.findings.is_empty(), "{:#?}", res.findings);
    assert!(srv.posts().is_empty(), "no contact form, so nothing to POST");
    assert!(!log.contains(" POST "));
}

#[tokio::test]
async fn every_host_gets_a_manual_review_checklist_tailored_by_what_was_noticed() {
    let srv = spawn(Mode::Weak).await;
    let (res, _) = scan(&srv, false, false).await; // passive is enough: surface-map is a passive check
    let areas: Vec<&str> = res.manual_review.iter().map(|i| i.area.as_str()).collect();
    for baseline in ["Authentication and session handling", "Role and privilege handling", "Object ownership", "Multi-step flows"] {
        assert!(areas.iter().any(|a| a.starts_with(baseline)), "missing baseline {baseline}: {areas:?}");
    }
    assert!(areas.iter().any(|a| a.starts_with("Login, lockout")), "the login page was noticed: {areas:?}");
    assert!(areas.iter().any(|a| a.starts_with("WordPress")), "WordPress was fingerprinted: {areas:?}");

    let hard = spawn(Mode::Hardened).await;
    let (res2, _) = scan(&hard, false, false).await;
    assert_eq!(res2.manual_review.len(), 4, "a site with nothing notable still gets the baseline, no more: {:?}", res2.manual_review.iter().map(|i| &i.area).collect::<Vec<_>>());

    // and it is rendered
    let rep = vulnpilot_core::report::ScanReport::new("passive", time::OffsetDateTime::now_utc(), vec![res], vec![]);
    let html = vulnpilot_core::render::to_html(&rep).unwrap();
    assert!(html.contains("Manual review checklist") && html.contains("Object ownership"));
    let md = vulnpilot_core::render::to_markdown(&rep);
    assert!(md.contains("## Manual review checklist") && md.contains("Login, lockout"));
}

#[tokio::test]
async fn a_passive_rescan_does_not_resolve_findings_only_the_active_checks_could_produce() {
    use vulnpilot_core::store::Store;
    let srv = spawn(Mode::Weak).await;
    let scope = Scope::from_yaml_str(&format!("rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {}\n    scheme: http\n    active_ok: true\n", srv.host())).unwrap();
    let mut store = Store::open_in_memory().unwrap();
    let run = |active: bool| {
        let scope = scope.clone();
        async move {
            let client = ScopedClient::new(scope.clone(), ClientOptions { active_enabled: active, ..Default::default() }).unwrap();
            let res = Scanner::new(client, active).scan_host(&scope.hosts[0]).await;
            vulnpilot_core::report::ScanReport::new(if active { "active" } else { "passive" }, time::OffsetDateTime::now_utc(), vec![res], vec![])
        }
    };
    let mut a = run(true).await;
    let s1 = store.save_scan(&mut a, &scope).unwrap();
    assert!(a.findings().any(|f| f.tier == Tier::Active));
    let mut p = run(false).await;
    let s2 = store.save_scan(&mut p, &scope).unwrap();
    assert!(s2.diff.resolved_findings().iter().all(|f| f.tier != Tier::Active), "active findings must not read as fixed just because this scan was passive");
    assert!(s2.diff.hosts[0].unverified.iter().any(|f| f.tier == Tier::Active), "they are reported as 'not re-checked'");
    let mut a2 = run(true).await;
    let s3 = store.save_scan(&mut a2, &scope).unwrap();
    assert!(s3.diff.new_findings().iter().all(|f| f.tier != Tier::Active), "the active findings are NOT new the second time they are checked: {:?}", s3.diff.new_findings().iter().map(|f| &f.title).collect::<Vec<_>>());
    let _ = s1;
}
