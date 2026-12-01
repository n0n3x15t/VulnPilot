//! Nuclei end to end. The scope guarantees are tested against the REAL `nuclei` binary when one is available
//! (set `VULNPILOT_NUCLEI=/path/to/nuclei`, or have it on PATH); otherwise these tests skip with a message.
//! Fixture templates in `tests/nuclei-templates/` are written to try to escape: a POST, a hard-coded external
//! URL, an HTTPS tunnel, a redirect to an off-scope host, and templates tagged with forbidden categories.

use std::path::PathBuf;

use testtarget::{spawn, Mode};
use vulnpilot_core::client::{ClientOptions, ScopedClient};
use vulnpilot_core::nuclei::{self, NucleiOptions, NucleiTier};
use vulnpilot_core::scope::Scope;
use vulnpilot_core::threat::ThreatData;

fn templates() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("nuclei-templates")
}

fn opts() -> Option<NucleiOptions> {
    let o = NucleiOptions { templates_dir: Some(templates()), ..Default::default() };
    if nuclei::find_binary(&o).is_none() {
        eprintln!("SKIPPED: nuclei is not installed (set VULNPILOT_NUCLEI). {}", nuclei::INSTALL_HINT);
        return None;
    }
    let home = std::env::temp_dir().join(format!("vp-nuclei-home-{}-{}", std::process::id(), rand_u64()));
    std::fs::create_dir_all(&home).unwrap();
    Some(NucleiOptions { extra_env: vec![("HOME".into(), home.to_string_lossy().into_owned())], ..o })
}

fn rand_u64() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
}

fn setup(active_ok: bool, active: bool, server: &testtarget::TestServer) -> (ScopedClient, vulnpilot_core::HostEntry, PathBuf) {
    let scope = Scope::from_yaml_str(&format!(
        "rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {}\n    scheme: http\n    active_ok: {active_ok}\n",
        server.host()
    ))
    .unwrap();
    let log = std::env::temp_dir().join(format!("vp-nuclei-audit-{}-{}.log", std::process::id(), rand_u64()));
    let client = ScopedClient::new(scope.clone(), ClientOptions { audit_log: Some(log.clone()), active_enabled: active, ..Default::default() }).unwrap();
    (client, scope.hosts[0].clone(), log)
}

#[tokio::test]
async fn safe_tier_finds_things_but_cannot_post_leave_scope_or_run_forbidden_templates() {
    let Some(o) = opts() else { return };
    let srv = spawn(Mode::Weak).await;
    // the worst case for the safe tier: the whole scan was started with --active on an active_ok host
    let (client, host, log) = setup(true, true, &srv);

    let run = nuclei::run_tier(&client, std::slice::from_ref(&host), NucleiTier::Safe, &o, &ThreatData::default()).await.unwrap();
    assert!(run.completed, "nuclei should exit cleanly: errors={:?} stderr={:?}", run.errors, run.stderr_tail);

    // 1. the legitimate detection works, and is reported against the REAL host, never the synthetic address
    let ids: Vec<&str> = run.findings.iter().map(|(_, f)| f.endpoint.as_str()).collect();
    let dbg = run.findings.iter().find(|(_, f)| f.endpoint == "/debug.log [vp-debug-log]").unwrap_or_else(|| panic!("debug.log template did not match: {ids:?}\nerrors={:?}\nstderr={:?}", run.errors, run.stderr_tail));
    assert_eq!(dbg.0, srv.host());
    assert_eq!(dbg.1.host, srv.host());
    assert_eq!(dbg.1.check_id, "nuclei");
    assert_eq!(dbg.1.cve.as_deref(), Some("CVE-2099-4242"));
    assert!(!dbg.1.evidence.request.contains("127.77.0."), "{}", dbg.1.evidence.request);

    // 2. forbidden categories never ran, even though they would have matched
    assert!(!ids.iter().any(|e| e.contains("vp-bruteforce") || e.contains("vp-default-login")), "forbidden templates ran: {ids:?}");
    // 3. the active-tier-only template did not run in the safe tier
    assert!(!ids.iter().any(|e| e.contains("vp-post-active-tier")));
    // 4. a POST from the safe tier was blocked by the proxy (the target would have answered "Ada")
    assert!(!ids.iter().any(|e| e.contains("vp-post-safe-tier")), "a POST reached the target in the safe tier: {ids:?}");

    // 5. everything that matters is in the audit log
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains(" GET ") && text.contains("/debug.log check=nuclei -> 200"), "{text}");
    assert!(text.contains("POST") && text.contains("BLOCKED:active-not-permitted"), "the POST attempt must be logged as blocked:\n{text}");
    assert!(text.contains("BLOCKED:off-scope-or-unknown-target"), "the hard-coded external URL must be logged as blocked:\n{text}");
    assert!(text.contains("evil.invalid"), "the blocked destination is recorded");
    assert!(!text.lines().any(|l| l.contains("evil.invalid") && !l.contains("BLOCKED")), "NOTHING may be sent to the external host:\n{text}");
    assert!(run.blocked >= 2, "blocked={}", run.blocked);

    // 6. the redirect-following template came back through the proxy and was neutralised, not followed off-scope
    assert!(!text.lines().any(|l| l.contains("/pwn") && !l.contains("BLOCKED")), "{text}");
    // only the one real host was ever contacted
    for l in text.lines().filter(|l| !l.contains("BLOCKED")) {
        assert!(l.contains(&format!(" {} ", srv.host())), "unexpected destination: {l}");
    }
}

#[tokio::test]
async fn active_tier_may_post_only_with_the_flag_and_the_host_opt_in() {
    let Some(o) = opts() else { return };
    let srv = spawn(Mode::Weak).await;

    // --active and active_ok: the active-tier POST template reaches the target
    {
        let (client, host, log) = setup(true, true, &srv);
        let run = nuclei::run_tier(&client, std::slice::from_ref(&host), NucleiTier::Active, &o, &ThreatData::default()).await.unwrap();
        assert!(run.completed, "{:?} {:?}", run.errors, run.stderr_tail);
        let f = run.findings.iter().find(|(_, f)| f.endpoint.contains("vp-post-active-tier")).unwrap_or_else(|| panic!("{:?}", run.findings.iter().map(|x| &x.1.endpoint).collect::<Vec<_>>()));
        assert_eq!((f.1.check_id.as_str(), f.1.tier), ("nuclei-active", vulnpilot_core::Tier::Active));
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains(" POST ") && text.contains("/api/contacts check=nuclei-active -> 200"), "{text}");
    }
    // active_ok: false: the proxy refuses the POST even though --active was passed
    {
        let (client, host, log) = setup(false, true, &srv);
        let run = nuclei::run_tier(&client, std::slice::from_ref(&host), NucleiTier::Active, &o, &ThreatData::default()).await.unwrap();
        assert!(run.findings.iter().all(|(_, f)| !f.endpoint.contains("vp-post-active-tier")), "POST must need the host opt-in too");
        assert!(std::fs::read_to_string(&log).unwrap().contains("BLOCKED:active-not-permitted"));
    }
}

#[tokio::test]
async fn nuclei_is_stopped_promptly_when_the_stop_flag_is_set() {
    let Some(o) = opts() else { return };
    let srv = spawn(Mode::Weak).await;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let scope = Scope::from_yaml_str(&format!("rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {}\n    scheme: http\n", srv.host())).unwrap();
    let client = ScopedClient::new(scope.clone(), ClientOptions { stop: stop.clone(), ..Default::default() }).unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let t = std::time::Instant::now();
    let run = nuclei::run_tier(&client, &scope.hosts, NucleiTier::Safe, &o, &ThreatData::default()).await.unwrap();
    assert!(!run.completed, "a stopped run must not count as completed");
    assert!(run.errors.iter().any(|e| e.contains("stopped")));
    assert!(t.elapsed() < std::time::Duration::from_secs(20), "{:?}", t.elapsed());
}
