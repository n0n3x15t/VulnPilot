//! Phase 1 end to end: remaining passive checks, scoring (KEV override), and reports,
//! all against the local `testtarget`. No real site is contacted.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use testtarget::{fake_stripe_key, spawn, Mode, TestServer, DB_PASSWORD};
use vulnpilot_core::check::{Check, CheckContext};
use vulnpilot_core::checks::email_dns::EmailDns;
use vulnpilot_core::client::{ClientOptions, ScopedClient};
use vulnpilot_core::dns::{Dns, ScopedDns};
use vulnpilot_core::render;
use vulnpilot_core::report::ScanReport;
use vulnpilot_core::scanner::{now, HostResult, Scanner};
use vulnpilot_core::scope::Scope;
use vulnpilot_core::threat::{KevInfo, ThreatData};
use vulnpilot_core::{scoring, Finding, Severity};

fn scope_yaml(servers: &[&TestServer]) -> String {
    let mut y = String::from("rate_limit_per_sec: 300\nmax_concurrency: 4\nrequire_ownership_proof: false\nhosts:\n");
    for s in servers {
        y.push_str(&format!("  - host: {}\n    scheme: http\n    exposure: internet\n    data_sensitivity: medium\n", s.host()));
    }
    y
}

fn audit(name: &str) -> PathBuf {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    std::env::temp_dir().join(format!("vp-p1-{name}-{}-{n}.log", std::process::id()))
}

async fn scan_first(servers: &[&TestServer], log: &Path) -> (Scope, HostResult) {
    let scope = Scope::from_yaml_str(&scope_yaml(servers)).unwrap();
    let host = scope.hosts[0].clone();
    let client = ScopedClient::new(scope.clone(), ClientOptions { audit_log: Some(log.to_path_buf()), ..Default::default() }).unwrap();
    (scope, Scanner::new(client, false).scan_host(&host).await)
}

fn by<'a>(r: &'a HostResult, check: &str) -> Vec<&'a Finding> {
    r.findings.iter().filter(|f| f.check_id == check).collect()
}

#[tokio::test]
async fn weak_target_new_checks() {
    let srv = spawn(Mode::Weak).await;
    let (_, res) = scan_first(&[&srv], &audit("weak")).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);

    // cookie-flags: static admin session cookie => High, value never shown
    let ck = by(&res, "cookie-flags");
    assert_eq!(ck.len(), 1, "{ck:#?}");
    assert_eq!(ck[0].severity, Severity::High);
    assert!(ck[0].evidence.note.contains("[value hidden]"));
    assert!(ck[0].evidence.note.contains("HttpOnly") && ck[0].evidence.note.contains("SameSite"));
    assert!(!ck[0].evidence.note.contains("admin_session"));
    assert!(ck[0].remediation.contains("128 bits"));

    // software-fingerprint: Apache 2.4.49 => both seeded CVEs, with CVE ids; WordPress/plugin at Info
    let sw = by(&res, "software-fingerprint");
    let cve = |id: &str| sw.iter().find(|f| f.cve.as_deref() == Some(id)).unwrap_or_else(|| panic!("missing {id}: {sw:#?}"));
    assert_eq!(cve("CVE-2021-42013").severity, Severity::Critical);
    assert_eq!(cve("CVE-2021-41773").severity, Severity::High);
    assert!(cve("CVE-2021-42013").remediation.contains("2.4.51"));
    assert!(sw.iter().any(|f| f.severity == Severity::Info && f.title.contains("WordPress 6.1.1")));
    assert!(sw.iter().any(|f| f.severity == Severity::Info && f.title.contains("akismet")));

    // wp-user-enum: both vectors, Low, usernames masked
    let wp = by(&res, "wp-user-enum");
    assert_eq!(wp.len(), 2, "{wp:#?}");
    assert!(wp.iter().all(|f| f.severity == Severity::Low));
    let json = serde_json::to_string(&wp).unwrap();
    assert!(json.contains("a***n"), "masked name expected: {json}");
    assert!(!json.contains("bobby"), "usernames must be masked: {json}");

    // info-disclosure: Stripe key Medium; tenant, redirect, weak state Low
    let info = by(&res, "info-disclosure");
    assert!(info.iter().any(|f| f.severity == Severity::Medium && f.evidence.note.contains("Stripe")), "{info:#?}");
    for needle in ["tenant ID", "redirect URI", "OAuth state"] {
        assert!(info.iter().any(|f| f.severity == Severity::Low && f.evidence.note.contains(needle)), "missing {needle}: {info:#?}");
    }
    let all = serde_json::to_string(&res.findings).unwrap();
    assert!(!all.contains(&fake_stripe_key()), "leaked the Stripe key");
    assert!(!all.contains("4b5a-6978"), "leaked the full tenant id");
    assert!(!all.contains(DB_PASSWORD));

    // every finding has a concrete fix and unique diff key
    assert!(res.findings.iter().all(|f| !f.remediation.trim().is_empty()));
    let mut keys: Vec<String> = res.findings.iter().map(|f| f.key()).collect();
    let n = keys.len();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), n, "diff keys (check+host+endpoint) must be unique");
}

#[tokio::test]
async fn hardened_target_is_still_clean_with_all_nine_checks() {
    let srv = spawn(Mode::Hardened).await;
    let (_, res) = scan_first(&[&srv], &audit("hard")).await;
    assert!(res.reachable && res.errors.is_empty(), "{:?}", res.errors);
    assert!(res.findings.is_empty(), "{:#?}", res.findings);
}

#[tokio::test]
async fn origin_exposure_flags_a_direct_origin_behind_a_cdn() {
    let cdn = spawn(Mode::CdnFront).await;
    let origin = spawn(Mode::Origin).await;
    let (_, res) = scan_first(&[&cdn, &origin], &audit("origin")).await;
    let o = by(&res, "origin-exposure");
    assert_eq!(o.len(), 1, "{o:#?}");
    assert_eq!(o[0].severity, Severity::Medium);
    assert_eq!(o[0].host, origin.host(), "the finding is about the origin host");
    assert!(o[0].evidence.note.contains("Cloudflare"));
    assert!(o[0].remediation.contains("CDN"));
}

#[tokio::test]
async fn two_cdn_fronted_hosts_are_not_an_origin_leak() {
    let a = spawn(Mode::CdnFront).await;
    let b = spawn(Mode::CdnFront).await;
    let (_, res) = scan_first(&[&a, &b], &audit("cdn2")).await;
    assert!(by(&res, "origin-exposure").is_empty());
}

#[tokio::test]
async fn unrelated_second_host_is_not_flagged_as_origin() {
    let cdn = spawn(Mode::CdnFront).await;
    let other = spawn(Mode::Weak).await; // different title, no CDN headers
    let (_, res) = scan_first(&[&cdn, &other], &audit("unrel")).await;
    assert!(by(&res, "origin-exposure").is_empty());
}

#[tokio::test]
async fn kev_membership_forces_a_finding_to_the_top_of_the_report() {
    let srv = spawn(Mode::Weak).await;
    let (scope, res) = scan_first(&[&srv], &audit("kev")).await;

    // KEV data marks the LOWER-severity Apache CVE as exploited in the wild.
    let mut threat = ThreatData::seed();
    threat.kev.insert("CVE-2021-41773".into(), KevInfo { due_date: Some("2026-12-15".into()), ..Default::default() });

    let mut hosts = vec![res];
    let note = scoring::score_hosts(&scope, &threat, &mut hosts);
    assert!(note.is_none(), "KEV data is present, no fallback note expected");
    let rep = ScanReport::new("passive", now(), hosts, vec![]);

    let ranked = rep.ranked();
    assert_eq!(ranked[0].cve.as_deref(), Some("CVE-2021-41773"), "KEV must outrank the Critical findings");
    assert!(ranked[0].kev);
    // High 7.5 x KEV 1.5 = 11.3, above the Critical (10.0) findings. (The "KEV beats a HIGHER score"
    // case is proven in scoring::tests::kev_outranks_everything_even_a_lower_score.)
    assert!(ranked[0].score > 11.0, "{}", ranked[0].score);
    assert!(ranked.iter().skip(1).all(|f| !f.kev));

    let html = render::to_html(&rep).unwrap();
    assert!(html.contains("exploited in the wild"));
    let md = render::to_markdown(&rep);
    assert!(md.contains("| VP-001 | High · KEV |"), "{}", md.lines().find(|l| l.contains("VP-001")).unwrap_or(""));
}

#[tokio::test]
async fn missing_threat_data_falls_back_to_severity_and_says_so() {
    let srv = spawn(Mode::Weak).await;
    let (scope, res) = scan_first(&[&srv], &audit("nokev")).await;
    let mut hosts = vec![res];
    let note = scoring::score_hosts(&scope, &ThreatData::seed(), &mut hosts);
    assert!(note.as_deref().unwrap().contains("No KEV/EPSS data"));
    assert!(hosts[0].findings.iter().all(|f| !f.kev));
    assert!(hosts[0].findings.iter().all(|f| f.score > 0.0));
    let rep = ScanReport::new("passive", now(), hosts, vec![]).with_scoring_note(note);
    assert!(render::to_html(&rep).unwrap().contains("No KEV/EPSS data"));
}

#[tokio::test]
async fn scores_use_host_exposure_and_sensitivity() {
    let srv = spawn(Mode::Weak).await;
    let log = audit("score");
    let y = format!(
        "rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {}\n    scheme: http\n    exposure: internal\n    data_sensitivity: low\n",
        srv.host()
    );
    let scope = Scope::from_yaml_str(&y).unwrap();
    let client = ScopedClient::new(scope.clone(), ClientOptions { audit_log: Some(log), ..Default::default() }).unwrap();
    let mut hosts = vec![Scanner::new(client, false).scan_host(&scope.hosts[0]).await];
    scoring::score_hosts(&scope, &ThreatData::seed(), &mut hosts);
    let env = hosts[0].findings.iter().find(|f| f.endpoint == "/.env").unwrap();
    assert_eq!(env.score, 4.0, "Critical 10 x internal 0.5 x low 0.8");
}

#[tokio::test]
async fn reports_render_from_a_real_scan_and_round_trip_json() {
    let srv = spawn(Mode::Weak).await;
    let (scope, res) = scan_first(&[&srv], &audit("render")).await;
    let mut hosts = vec![res];
    let note = scoring::score_hosts(&scope, &ThreatData::seed(), &mut hosts);
    let rep = ScanReport::new("passive", now(), hosts, vec![]).with_scoring_note(note);

    let html = render::to_html(&rep).unwrap();
    for needle in ["External Vulnerability Assessment", "Findings index", "Finding details", "Recommended fix", "VP-001", "Limits of this report"] {
        assert!(html.contains(needle), "html missing {needle}");
    }
    assert!(!html.contains(DB_PASSWORD) && !html.contains(&fake_stripe_key()));
    assert!(!html.contains("<script"), "report must contain no script tags");

    let md = render::to_markdown(&rep);
    assert!(md.starts_with("# External Vulnerability Assessment"));
    assert!(md.contains("## Findings index") && md.contains("### VP-001"));
    assert!(!md.contains(DB_PASSWORD) && !md.contains(&fake_stripe_key()));

    let json = rep.to_json().unwrap();
    let back: ScanReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back.findings().count(), rep.findings().count());
    assert!(back.findings().all(|f| f.score > 0.0));
}

// ---- email-dns, with a mock resolver ----

struct MockDns(std::collections::HashMap<String, Vec<String>>);

#[async_trait]
impl Dns for MockDns {
    async fn txt(&self, name: &str) -> anyhow::Result<Vec<String>> {
        Ok(self.0.get(name).cloned().unwrap_or_default())
    }
    async fn ips(&self, _name: &str) -> anyhow::Result<Vec<IpAddr>> {
        Ok(vec![])
    }
}

fn mail_ctx(records: &[(&str, &[&str])], log: &Path) -> CheckContext {
    let scope = Scope::from_yaml_str("rate_limit_per_sec: 100\nrequire_ownership_proof: false\nhosts:\n  - host: example.test\n").unwrap();
    let client = ScopedClient::new(scope.clone(), ClientOptions { audit_log: Some(log.to_path_buf()), ..Default::default() }).unwrap();
    let map = records.iter().map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect())).collect();
    let dns = ScopedDns::new(Arc::new(MockDns(map)), client.clone());
    CheckContext::new(client, scope.hosts[0].clone(), None).with_dns(Some(dns))
}

#[tokio::test]
async fn email_dns_flags_weak_dmarc_and_spf_and_is_clean_when_strong() {
    let log = audit("mail");
    let weak = mail_ctx(&[("_dmarc.example.test", &["v=DMARC1; p=none"]), ("example.test", &["v=spf1 +all"])], &log);
    let f = EmailDns.run(&weak).await;
    assert_eq!(f.len(), 2, "{f:#?}");
    assert!(f.iter().all(|f| f.severity == Severity::Low && !f.remediation.is_empty()));
    assert!(f.iter().any(|f| f.evidence.note.contains("p=none") && f.evidence.note.contains("rua")));
    assert!(f.iter().any(|f| f.evidence.note.contains("+all")));

    let strong = mail_ctx(
        &[("_dmarc.example.test", &["v=DMARC1; p=reject; rua=mailto:d@example.test"]), ("example.test", &["v=spf1 include:_spf.example.net -all"])],
        &log,
    );
    assert!(EmailDns.run(&strong).await.is_empty());

    let missing = mail_ctx(&[], &log);
    let f = EmailDns.run(&missing).await;
    assert_eq!(f.len(), 2);
    assert!(f.iter().any(|f| f.evidence.note.contains("no DMARC")) && f.iter().any(|f| f.evidence.note.contains("no SPF")));
    let log_text = std::fs::read_to_string(&log).unwrap();
    assert!(log_text.contains("DNS-TXT _dmarc.example.test") && log_text.contains("check=email-dns"));
}

#[tokio::test]
async fn email_dns_without_a_resolver_reports_incomplete_not_clean() {
    let scope = Scope::from_yaml_str("rate_limit_per_sec: 100\nrequire_ownership_proof: false\nhosts:\n  - host: example.test\n").unwrap();
    let client = ScopedClient::new(scope.clone(), ClientOptions::default()).unwrap();
    let ctx = CheckContext::new(client, scope.hosts[0].clone(), None);
    assert!(EmailDns.run(&ctx).await.is_empty());
    assert!(ctx.take_errors().iter().any(|e| e.contains("no DNS resolver")));
}

#[tokio::test]
async fn scoped_dns_refuses_names_outside_scope_and_logs_them() {
    let log = audit("dnsblock");
    let ctx = mail_ctx(&[], &log);
    let dns = ctx.dns.clone().unwrap();
    assert!(dns.txt("_dmarc.example.test", "t").await.is_ok());
    assert!(dns.txt("sub.example.test", "t").await.is_ok(), "labels under an in-scope host are in scope");
    for bad in ["evil.test", "example.test.evil.test", "notexample.test", "gmail.com"] {
        assert!(dns.txt(bad, "t").await.is_err(), "{bad} must be refused");
        assert!(dns.ips(bad, "t").await.is_err(), "{bad} must be refused (A)");
    }
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("evil.test") && text.contains("BLOCKED:out-of-scope"));
}
