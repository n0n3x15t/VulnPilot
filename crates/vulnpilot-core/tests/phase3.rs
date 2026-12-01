//! Phase 3 end to end: dependency audit (OSV), registries, KEV tracker, EPSS, caching, outages and alerts,
//! against a local stand-in for the feeds. (The same code was also exercised against the live services.)

use std::path::{Path, PathBuf};
use std::time::Duration;

use testtarget::{kev_catalog, osv_vuln, spawn_feeds, spawn_webhook, FeedMock};
use vulnpilot_core::alert::{self, AlertSink, SlackSink};
use vulnpilot_core::dep_audit::{self, AuditOptions, AuditOutcome, ProjectInput};
use vulnpilot_core::deps;
use vulnpilot_core::feeds::{FeedClient, FeedConfig, RegistryUrls};
use vulnpilot_core::store::{SavedScan, Store};
use vulnpilot_core::sync;
use vulnpilot_core::threat::ThreatData;
use vulnpilot_core::{scoring, Severity};

fn cfg(m: &FeedMock, audit_log: Option<PathBuf>) -> FeedConfig {
    FeedConfig {
        osv: m.url(""),
        kev: m.url("/kev.json"),
        epss: m.url("/epss"),
        registries: RegistryUrls {
            npm: m.url("/npm"),
            pypi: m.url("/pypi"),
            crates_index: m.url("/crates"),
            go_proxy: m.url("/go"),
            rubygems: m.url("/gems"),
            packagist: m.url("/packagist"),
        },
        system_proxy: false,
        audit_log,
        min_interval: Duration::from_millis(0),
    }
}

fn feeds(m: &FeedMock) -> FeedClient {
    FeedClient::new(cfg(m, None)).unwrap()
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vp-p3-{name}-{}-{}", std::process::id(), rand_u32()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn rand_u32() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
}

fn write(dir: &Path, rel: &str, body: &str) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

fn npm_lock(pkgs: &[(&str, &str)]) -> String {
    let entries: Vec<String> = pkgs.iter().map(|(n, v)| format!("\"node_modules/{n}\":{{\"version\":\"{v}\"}}")).collect();
    format!("{{\"lockfileVersion\":3,\"packages\":{{\"\":{{\"name\":\"app\"}},{}}}}}", entries.join(","))
}

/// The CLI's audit pipeline: discover, audit, score, record.
async fn run_audit(store: &mut Store, f: &FeedClient, projects: &[(&str, &Path)], threat: &ThreatData, opts: &AuditOptions) -> (AuditOutcome, SavedScan) {
    let inputs: Vec<ProjectInput> = projects.iter().map(|(label, dir)| ProjectInput { label: label.to_string(), found: deps::discover(dir).unwrap() }).collect();
    let mut out = dep_audit::run_audit(store, f, inputs, threat, opts).await.unwrap();
    out.report.scoring_note = scoring::score_hosts_with(None, threat, &mut out.report.hosts);
    let saved = dep_audit::save_audit(store, &mut out).unwrap();
    (out, saved)
}

fn opts() -> AuditOptions {
    AuditOptions::default()
}

fn findings<'a>(o: &'a AuditOutcome, check: &str) -> Vec<&'a vulnpilot_core::Finding> {
    o.report.findings().filter(|f| f.check_id == check).collect()
}

// ---- audit -----------------------------------------------------------------------------------------------

#[tokio::test]
async fn audit_finds_vulnerable_and_outdated_packages_with_the_right_fix() {
    let m = spawn_feeds().await;
    m.add_vuln("npm", "lodash", "4.17.15", osv_vuln("GHSA-test-0001", Some("CVE-2099-5001"), "npm", "lodash", "4.0.0", Some("4.17.21"), "HIGH"));
    m.set_latest("npm", "lodash", "4.17.21");
    m.set_latest("npm", "left-pad", "1.3.0");
    m.set_latest("npm", "chalk", "4.1.0"); // up to date
    // `private-pkg` is unknown to the registry (404)
    let dir = tmp("basic");
    write(&dir, "package-lock.json", &npm_lock(&[("lodash", "4.17.15"), ("left-pad", "1.1.0"), ("chalk", "4.1.0"), ("private-pkg", "1.0.0")]));

    let mut store = Store::open_in_memory().unwrap();
    let (out, saved) = run_audit(&mut store, &feeds(&m), &[("web", &dir)], &ThreatData::default(), &opts()).await;

    let vuln = findings(&out, "dependency-vuln");
    assert_eq!(vuln.len(), 1);
    assert_eq!(vuln[0].severity, Severity::High);
    assert_eq!(vuln[0].host, "deps:web");
    assert_eq!(vuln[0].cve.as_deref(), Some("CVE-2099-5001"));
    assert!(vuln[0].remediation.contains("Upgrade lodash to >= 4.17.21"), "{}", vuln[0].remediation);
    assert!(!vuln[0].remediation.contains("99.0.0"), "the fix must come from the queried package, not an unrelated one in the same record");
    assert!(vuln[0].evidence.note.contains(">= 4.0.0, < 4.17.21") && vuln[0].evidence.note.contains("GHSA-test-0001"));

    // outdated: only left-pad (exact, not vulnerable, newer exists). Not chalk (current), not private-pkg (404),
    // and not lodash (already reported as vulnerable)
    let old = findings(&out, "dependency-outdated");
    assert_eq!(old.len(), 1, "{:#?}", old.iter().map(|f| &f.title).collect::<Vec<_>>());
    assert!(old[0].title.contains("left-pad 1.1.0 is outdated (latest 1.3.0)"));
    assert_eq!(old[0].severity, Severity::Info);

    assert_eq!(out.unchecked, 0);
    assert_eq!(out.report.hosts[0].checks_completed, vec!["dependency-vuln".to_string(), "dependency-outdated".to_string()]);
    assert!(saved.diff.hosts[0].first_scan);

    // the data OSV sees is only coordinates: one batch, one detail query, for the vulnerable package alone
    assert_eq!(m.n("osv_batch"), 1);
    assert_eq!(m.osv_queried(), vec!["npm/lodash@4.17.15".to_string()]);

    // the Packages-screen rows
    let rows = store.latest_dependencies(Some("web")).unwrap();
    let lodash = rows.iter().find(|r| r.name == "lodash").unwrap();
    assert_eq!((lodash.fixed_version.as_deref(), lodash.outdated, lodash.exact), (Some("4.17.21"), false, true));
    assert!(lodash.advisory_ids.contains(&"CVE-2099-5001".to_string()));
    let lp = rows.iter().find(|r| r.name == "left-pad").unwrap();
    assert!(lp.outdated && lp.latest_version.as_deref() == Some("1.3.0"));
}

#[tokio::test]
async fn caching_means_a_rerun_sends_nothing_and_refresh_asks_again() {
    let m = spawn_feeds().await;
    m.add_vuln("npm", "lodash", "4.17.15", osv_vuln("GHSA-test-0001", None, "npm", "lodash", "4.0.0", Some("4.17.21"), "HIGH"));
    m.set_latest("npm", "left-pad", "1.3.0");
    let dir = tmp("cache");
    write(&dir, "package-lock.json", &npm_lock(&[("lodash", "4.17.15"), ("left-pad", "1.1.0")]));
    let mut store = Store::open_in_memory().unwrap();
    let f = feeds(&m);

    let (first, _) = run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &opts()).await;
    let calls = (m.n("osv_batch"), m.n("osv_query"), m.n("registry"));
    assert_eq!(calls, (1, 1, 2), "lodash + left-pad registry lookups");

    let (second, saved) = run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &opts()).await;
    assert_eq!((m.n("osv_batch"), m.n("osv_query"), m.n("registry")), calls, "a fresh cache means zero new requests");
    assert_eq!(second.report.findings().count(), first.report.findings().count());
    assert!(saved.diff.new_findings().is_empty() && saved.diff.resolved_findings().is_empty());
    assert_eq!(saved.diff.still_open_findings().len(), 2, "same findings, and they keep their age");

    let (_, _) = run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &AuditOptions { refresh: true, ..opts() }).await;
    assert!(m.n("osv_batch") > calls.0 && m.n("registry") > calls.2, "--refresh ignores the cache");
}

#[tokio::test]
async fn upgrading_the_package_resolves_the_finding_and_keeps_ages_while_it_lasts() {
    let m = spawn_feeds().await;
    m.add_vuln("npm", "lodash", "4.17.15", osv_vuln("GHSA-test-0001", None, "npm", "lodash", "4.0.0", Some("4.17.21"), "HIGH"));
    let dir = tmp("upgrade");
    write(&dir, "package-lock.json", &npm_lock(&[("lodash", "4.17.15")]));
    let mut store = Store::open_in_memory().unwrap();
    let f = feeds(&m);
    let o = AuditOptions { check_outdated: false, ..opts() };

    let (a, _) = run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &o).await;
    let first_seen = a.report.findings().next().unwrap().first_seen;
    let (b, s2) = run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &o).await;
    assert_eq!(b.report.findings().next().unwrap().first_seen, first_seen);
    assert_eq!(s2.diff.still_open_findings().len(), 1);

    // the team upgrades
    write(&dir, "package-lock.json", &npm_lock(&[("lodash", "4.17.21")]));
    let (c, s3) = run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &o).await;
    assert_eq!(c.report.findings().count(), 0);
    assert_eq!(s3.diff.resolved_findings().len(), 1, "the lockfile no longer has the vulnerable version: proven fixed");
}

// ---- failure modes: "could not check" is never "fixed" ---------------------------------------------------

#[tokio::test]
async fn an_osv_outage_never_resolves_findings_and_the_cache_is_used_when_there_is_one() {
    let m = spawn_feeds().await;
    m.add_vuln("npm", "lodash", "4.17.15", osv_vuln("GHSA-test-0001", None, "npm", "lodash", "4.0.0", Some("4.17.21"), "HIGH"));
    let dir = tmp("outage");
    write(&dir, "package-lock.json", &npm_lock(&[("lodash", "4.17.15")]));
    let mut store = Store::open_in_memory().unwrap();
    let f = feeds(&m);
    let o = AuditOptions { check_outdated: false, ..opts() };
    run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &o).await;

    // OSV goes down; ask for a refresh so the cache is not trusted. The stale answer is used, with a note.
    m.set_outage(true);
    let (out, saved) = run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &AuditOptions { refresh: true, ..o.clone() }).await;
    assert_eq!(out.unchecked, 0, "the cached answer covers it");
    assert_eq!(out.report.findings().count(), 1);
    assert!(out.notes.iter().any(|n| n.contains("could not be reached")), "{:?}", out.notes);
    assert!(saved.diff.resolved_findings().is_empty());

    // A NEW package version with no cache and OSV down: unchecked, and the check is NOT marked completed
    write(&dir, "package-lock.json", &npm_lock(&[("lodash", "4.17.15"), ("brand-new", "1.0.0")]));
    let (out, saved) = run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &AuditOptions { refresh: true, ..o.clone() }).await;
    assert_eq!(out.unchecked, 1);
    assert!(!out.report.hosts[0].checks_completed.contains(&"dependency-vuln".to_string()));
    assert!(out.report.hosts[0].errors.iter().any(|e| e.contains("could not be checked")));
    assert!(saved.diff.resolved_findings().is_empty(), "an outage must never read as 'fixed'");
}

#[tokio::test]
async fn offline_mode_sends_nothing() {
    let m = spawn_feeds().await;
    m.add_vuln("npm", "lodash", "4.17.15", osv_vuln("GHSA-test-0001", None, "npm", "lodash", "4.0.0", Some("4.17.21"), "HIGH"));
    let dir = tmp("offline");
    write(&dir, "package-lock.json", &npm_lock(&[("lodash", "4.17.15")]));
    let mut store = Store::open_in_memory().unwrap();
    let f = feeds(&m);
    run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &opts()).await;
    let before = (m.n("osv_batch"), m.n("osv_query"), m.n("registry"));

    let (out, _) = run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &AuditOptions { offline: true, ..opts() }).await;
    assert_eq!((m.n("osv_batch"), m.n("osv_query"), m.n("registry")), before);
    assert_eq!(out.report.findings().filter(|f| f.check_id == "dependency-vuln").count(), 1);
    assert!(out.report.hosts[0].skipped_checks.iter().any(|s| s.contains("offline")));
}

#[tokio::test]
async fn an_empty_or_mistyped_path_does_not_look_like_everything_was_fixed() {
    let m = spawn_feeds().await;
    m.add_vuln("npm", "lodash", "4.17.15", osv_vuln("GHSA-test-0001", None, "npm", "lodash", "4.0.0", Some("4.17.21"), "HIGH"));
    let dir = tmp("emptied");
    write(&dir, "package-lock.json", &npm_lock(&[("lodash", "4.17.15")]));
    let mut store = Store::open_in_memory().unwrap();
    let f = feeds(&m);
    let o = AuditOptions { check_outdated: false, ..opts() };
    run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &o).await;

    let empty = tmp("empty-dir");
    let (out, saved) = run_audit(&mut store, &f, &[("web", &empty)], &ThreatData::default(), &o).await;
    assert!(!out.report.hosts[0].reachable);
    assert!(out.report.hosts[0].errors.iter().any(|e| e.contains("no supported dependency files")));
    assert!(saved.diff.resolved_findings().is_empty() && !saved.diff.hosts[0].assessed);
}

#[tokio::test]
async fn manifest_only_projects_are_checked_at_the_lowest_allowed_version_and_say_so() {
    let m = spawn_feeds().await;
    m.add_vuln("npm", "lodash", "4.0.0", osv_vuln("GHSA-test-0001", None, "npm", "lodash", "4.0.0", Some("4.17.21"), "HIGH"));
    m.set_latest("npm", "lodash", "4.17.21");
    let dir = tmp("manifest");
    write(&dir, "package.json", r#"{"dependencies":{"lodash":"^4.0.0"}}"#);
    let mut store = Store::open_in_memory().unwrap();
    let (out, _) = run_audit(&mut store, &feeds(&m), &[("web", &dir)], &ThreatData::default(), &opts()).await;
    let v = findings(&out, "dependency-vuln");
    assert_eq!(v.len(), 1);
    assert!(v[0].evidence.note.contains("LOWEST the declared range allows"));
    assert!(out.report.hosts[0].notes.iter().any(|n| n.contains("no lockfile found")));
    assert!(findings(&out, "dependency-outdated").is_empty(), "a range does not prove what is installed, so no 'outdated' claim");
}

// ---- KEV: tracker, escalation, cross-match, alert de-duplication -----------------------------------------

#[tokio::test]
async fn kev_sync_imports_then_reports_only_new_entries_and_survives_bad_downloads() {
    let m = spawn_feeds().await;
    let f = feeds(&m);
    let mut store = Store::open_in_memory().unwrap();

    m.set_kev(&kev_catalog(&[("CVE-2099-0001", "Acme", "Widget", "2026-01-01", "2026-01-22"), ("CVE-2099-0002", "Acme", "Gadget", "2026-02-01", "2026-02-22")]));
    let first = sync::sync_kev(&mut store, &f).await.unwrap();
    assert!(first.initial_import && first.new_entries.is_empty() && first.total == 2);

    m.set_kev(&kev_catalog(&[("CVE-2099-0001", "Acme", "Widget", "2026-01-01", "2026-01-22"), ("CVE-2099-0002", "Acme", "Gadget", "2026-02-01", "2026-02-22"), ("CVE-2099-0003", "Beta", "Thing", "2026-03-01", "2026-03-22")]));
    let second = sync::sync_kev(&mut store, &f).await.unwrap();
    assert_eq!(second.new_entries.iter().map(|e| e.cve.as_str()).collect::<Vec<_>>(), vec!["CVE-2099-0003"]);
    assert!(sync::sync_kev(&mut store, &f).await.unwrap().new_entries.is_empty(), "nothing new the third time");

    // a broken download changes nothing
    m.set_kev("<html>captive portal</html>");
    assert!(sync::sync_kev(&mut store, &f).await.is_err());
    m.set_kev(r#"{"vulnerabilities":[]}"#);
    assert!(sync::sync_kev(&mut store, &f).await.is_err(), "an empty catalog is refused, not treated as 'nothing is exploited'");
    m.set_outage(true);
    assert!(sync::sync_kev(&mut store, &f).await.is_err());
    assert_eq!(store.kev_count().unwrap(), 3, "the stored catalog is untouched by failures");

    // the digest
    let digest = alert::build_kev_digest(&second.new_entries).unwrap();
    assert!(!digest.urgent && digest.headline.contains("1 new"));
}

#[tokio::test]
async fn a_cve_added_to_kev_after_your_audit_still_matches_and_alerts_once() {
    let m = spawn_feeds().await;
    let f = feeds(&m);
    let hook = spawn_webhook().await;
    let sink = SlackSink::new(&hook.url("/hook")).unwrap();
    let mut store = Store::open_in_memory().unwrap();

    // the catalog does NOT contain the package's CVE yet
    m.set_kev(&kev_catalog(&[("CVE-2099-0100", "Other", "Thing", "2026-01-01", "2026-01-22")]));
    sync::sync_kev(&mut store, &f).await.unwrap();
    m.add_vuln("Packagist", "facade/ignition", "2.5.1", osv_vuln("GHSA-test-7777", Some("CVE-2099-7777"), "Packagist", "facade/ignition", "0", Some("2.5.2"), "CRITICAL"));
    let dir = tmp("kev-after");
    write(&dir, "composer.lock", r#"{"packages":[{"name":"facade/ignition","version":"v2.5.1"}],"packages-dev":[]}"#);
    let threat = store.threat_data().unwrap();
    let (out, _) = run_audit(&mut store, &f, &[("shop", &dir)], &threat, &AuditOptions { check_outdated: false, ..opts() }).await;
    assert!(out.report.findings().all(|f| !f.kev));
    assert!(sync::kev_check(&mut store).unwrap().matches.is_empty(), "not on the list yet");

    // CISA adds it. Nothing is re-audited, yet the next check sees it.
    m.set_kev(&kev_catalog(&[("CVE-2099-0100", "Other", "Thing", "2026-01-01", "2026-01-22"), ("CVE-2099-7777", "Laravel", "Ignition", "2026-06-01", "2026-06-22")]));
    let r = sync::sync_kev(&mut store, &f).await.unwrap();
    assert_eq!(r.new_entries.len(), 1);
    let check = sync::kev_check(&mut store).unwrap();
    assert_eq!(check.matches.len(), 1);
    let hit = &check.matches[0];
    assert_eq!((hit.cve.as_str(), hit.subject.as_str(), hit.location.as_str()), ("CVE-2099-7777", "Packagist facade/ignition 2.5.1", "project shop"));
    assert_eq!(hit.fixed_version.as_deref(), Some("2.5.2"));
    assert_eq!(hit.info.due_date.as_deref(), Some("2026-06-22"));
    assert_eq!(check.new.len(), 1);

    // alert it (urgent) and remember it
    let msg = alert::build_kev_match_alert(&check.new.iter().collect::<Vec<_>>()).unwrap();
    assert!(msg.urgent && msg.headline.contains("CVE-2099-7777") && msg.headline.contains("facade/ignition"));
    sink.send(&msg).await.unwrap();
    sync::mark_alerted(&mut store, &check.new).unwrap();
    let again = sync::kev_check(&mut store).unwrap();
    assert_eq!(again.matches.len(), 1);
    assert!(again.new.is_empty(), "already alerted: not alerted again");

    // fixed => the match and its alert record go away; a regression alerts again
    write(&dir, "composer.lock", r#"{"packages":[{"name":"facade/ignition","version":"v2.5.2"}],"packages-dev":[]}"#);
    let threat = store.threat_data().unwrap();
    run_audit(&mut store, &f, &[("shop", &dir)], &threat, &AuditOptions { check_outdated: false, ..opts() }).await;
    assert!(sync::kev_check(&mut store).unwrap().matches.is_empty());
    write(&dir, "composer.lock", r#"{"packages":[{"name":"facade/ignition","version":"v2.5.1"}],"packages-dev":[]}"#);
    run_audit(&mut store, &f, &[("shop", &dir)], &threat, &AuditOptions { check_outdated: false, ..opts() }).await;
    assert_eq!(sync::kev_check(&mut store).unwrap().new.len(), 1, "a regression is a new alert");
}

#[tokio::test]
async fn kev_membership_forces_critical_and_a_scan_alert_suppresses_the_duplicate_kev_alert() {
    let m = spawn_feeds().await;
    let f = feeds(&m);
    let mut store = Store::open_in_memory().unwrap();
    m.set_kev(&kev_catalog(&[("CVE-2099-8888", "Acme", "Lib", "2026-01-01", "2026-01-22")]));
    sync::sync_kev(&mut store, &f).await.unwrap();
    // advisory says LOW, but the CVE is exploited in the wild
    m.add_vuln("npm", "evil-lib", "1.0.0", osv_vuln("GHSA-test-8888", Some("CVE-2099-8888"), "npm", "evil-lib", "0", Some("1.0.1"), "LOW"));
    let dir = tmp("kev-force");
    write(&dir, "package-lock.json", &npm_lock(&[("evil-lib", "1.0.0")]));

    let threat = store.threat_data().unwrap();
    let (out, saved) = run_audit(&mut store, &f, &[("web", &dir)], &threat, &AuditOptions { check_outdated: false, ..opts() }).await;
    let fnd = out.report.findings().next().unwrap();
    assert_eq!(fnd.severity, Severity::Critical, "KEV overrides the advisory's LOW");
    assert!(fnd.kev);
    assert_eq!(fnd.score, 15.0, "Critical 10 x KEV 1.5");
    assert!(out.report.has_blocking());
    assert_eq!(out.report.ranked()[0].cve.as_deref(), Some("CVE-2099-8888"));

    // the audit alert announces it; `kev check` must then stay quiet about the same thing
    let msg = alert::build_scan_alert(&out.report, &saved.diff, Severity::Low).unwrap();
    assert!(msg.urgent && msg.headline.starts_with("FIX ASAP"));
    let kev_findings: Vec<&vulnpilot_core::Finding> = saved.diff.new_findings().into_iter().filter(|f| f.kev).collect();
    sync::mark_findings_alerted(&mut store, &kev_findings).unwrap();
    let check = sync::kev_check(&mut store).unwrap();
    assert_eq!(check.matches.len(), 1);
    assert!(check.new.is_empty(), "one problem, one alert");
}

#[tokio::test]
async fn a_kev_finding_blocks_even_at_low_severity() {
    use vulnpilot_core::report::ScanReport;
    use vulnpilot_core::scanner::HostResult;
    let mut f = vulnpilot_core::Finding::new("c", "t", Severity::Low, vulnpilot_core::Tier::Passive, "h", "/", vulnpilot_core::Evidence::new("r", "n", None), "fix");
    f.kev = true;
    let host = HostResult { host: "h".into(), reachable: true, skipped_checks: vec![], errors: vec![], checks_completed: vec![], notes: vec![], manual_review: vec![], findings: vec![f] };
    let rep = ScanReport::new("passive", time::OffsetDateTime::now_utc(), vec![host], vec![]);
    assert!(rep.has_blocking(), "exit code 2 for CI when anything is exploited in the wild");
}

// ---- EPSS / sync -----------------------------------------------------------------------------------------

#[tokio::test]
async fn epss_is_fetched_only_for_cves_we_hold_and_raises_the_score() {
    let m = spawn_feeds().await;
    let f = feeds(&m);
    let mut store = Store::open_in_memory().unwrap();
    m.add_vuln("npm", "lodash", "4.17.15", osv_vuln("GHSA-test-0001", Some("CVE-2099-5001"), "npm", "lodash", "4.0.0", Some("4.17.21"), "HIGH"));
    m.set_epss("CVE-2099-5001", 0.5);
    m.set_epss("CVE-2099-9999", 0.9); // a CVE we do not hold must not be requested
    let dir = tmp("epss");
    write(&dir, "package-lock.json", &npm_lock(&[("lodash", "4.17.15")]));
    let o = AuditOptions { check_outdated: false, ..opts() };

    assert_eq!(sync::sync_epss(&mut store, &f).await.unwrap(), 0, "nothing to look up before any audit");
    assert_eq!(m.n("epss"), 0, "no CVEs, so no request at all");

    let threat = store.threat_data().unwrap();
    run_audit(&mut store, &f, &[("web", &dir)], &threat, &o).await;
    assert_eq!(sync::sync_epss(&mut store, &f).await.unwrap(), 1);
    assert_eq!(m.n("epss"), 1);

    let threat = store.threat_data().unwrap();
    let (out, _) = run_audit(&mut store, &f, &[("web", &dir)], &threat, &o).await;
    assert_eq!(out.report.findings().next().unwrap().score, 11.3, "High 7.5 x (1 + 0.5), rounded to one decimal");
}

#[tokio::test]
async fn osv_refresh_re_asks_for_every_cached_package() {
    let m = spawn_feeds().await;
    let f = feeds(&m);
    let mut store = Store::open_in_memory().unwrap();
    let dir = tmp("refresh");
    write(&dir, "package-lock.json", &npm_lock(&[("lodash", "4.17.15"), ("left-pad", "1.1.0")]));
    let o = AuditOptions { check_outdated: false, ..opts() };
    let (clean, _) = run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &o).await;
    assert_eq!(clean.report.findings().count(), 0);

    // a new advisory is published for something already cached
    m.add_vuln("npm", "lodash", "4.17.15", osv_vuln("GHSA-test-0001", None, "npm", "lodash", "4.0.0", Some("4.17.21"), "HIGH"));
    let r = sync::refresh_osv(&mut store, &f).await.unwrap();
    assert_eq!((r.requested, r.refreshed), (2, 2));

    // an OFFLINE audit now already knows about it, because sync refreshed the cache
    let (after, saved) = run_audit(&mut store, &f, &[("web", &dir)], &ThreatData::default(), &AuditOptions { offline: true, ..o.clone() }).await;
    assert_eq!(after.report.findings().count(), 1);
    assert_eq!(saved.diff.new_findings().len(), 1);

    m.set_outage(true);
    let r = sync::refresh_osv(&mut store, &f).await.unwrap();
    assert_eq!(r.refreshed, 0, "a failed refresh is not reported as a refresh");
}

// ---- feed safety -----------------------------------------------------------------------------------------

#[tokio::test]
async fn an_audit_only_ever_talks_to_the_configured_feeds_and_sends_no_project_details() {
    let m = spawn_feeds().await;
    m.add_vuln("npm", "lodash", "4.17.15", osv_vuln("GHSA-test-0001", None, "npm", "lodash", "4.0.0", Some("4.17.21"), "HIGH"));
    m.set_latest("npm", "lodash", "4.17.21");
    let dir = tmp("secret-project-name");
    write(&dir, "package-lock.json", &npm_lock(&[("lodash", "4.17.15")]));
    let log = std::env::temp_dir().join(format!("vp-p3-feedlog-{}-{}.log", std::process::id(), rand_u32()));
    let f = FeedClient::new(cfg(&m, Some(log.clone()))).unwrap();
    let mut store = Store::open_in_memory().unwrap();
    run_audit(&mut store, &f, &[("acme-internal-billing", &dir)], &ThreatData::default(), &opts()).await;

    let text = std::fs::read_to_string(&log).unwrap();
    let host = format!("127.0.0.1:{}", m.addr.port());
    for line in text.lines() {
        assert!(line.contains(&format!(" {host} ")) && line.contains("check=feed:"), "unexpected destination: {line}");
        assert!(line.contains(" GET ") || line.contains(" POST "));
    }
    assert!(text.contains("feed:osv-batch") && text.contains("feed:osv-query") && text.contains("feed:registry"));
    assert!(!text.contains("acme-internal-billing") && !text.contains("secret-project-name"), "project names must never appear in feed traffic");
    // POSTs went only to OSV
    for line in text.lines().filter(|l| l.contains(" POST ")) {
        assert!(line.contains("/v1/query"), "{line}");
    }
}

// ---- reports ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn audit_reports_are_labelled_as_audits_and_show_notes() {
    let m = spawn_feeds().await;
    m.add_vuln("npm", "lodash", "4.0.0", osv_vuln("GHSA-test-0001", None, "npm", "lodash", "4.0.0", Some("4.17.21"), "HIGH"));
    let dir = tmp("report");
    write(&dir, "package.json", r#"{"dependencies":{"lodash":"^4.0.0"}}"#);
    let mut store = Store::open_in_memory().unwrap();
    let (out, saved) = run_audit(&mut store, &feeds(&m), &[("web", &dir)], &ThreatData::default(), &AuditOptions { check_outdated: false, ..opts() }).await;

    let html = vulnpilot_core::render::to_html(&out.report).unwrap();
    assert!(html.contains("<h1>Dependency Audit</h1>") && html.contains("Projects audited") && html.contains("no lockfile found"), "html");
    assert!(html.contains("advisory databases (OSV)") || html.contains("OSV"), "audit-specific limits paragraph");
    assert!(!html.contains("business-logic flaws"), "the host-scan caveat does not belong in an audit");
    assert!(html.contains("deps:web npm:lodash@4.0.0"), "location is readable: host and package separated");
    let md = vulnpilot_core::render::to_markdown(&out.report);
    assert!(md.starts_with("# Dependency Audit") && md.contains("Projects audited"));

    // and a stored audit re-renders from history
    let back = store.load_report(saved.id).unwrap();
    assert_eq!(back.mode, "audit");
}
