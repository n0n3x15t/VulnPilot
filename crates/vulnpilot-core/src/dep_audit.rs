//! Dependency audit: which packages do I run that are vulnerable (OSV) or merely outdated (registries)?
//!
//! The result is an ordinary [`ScanReport`] in mode `audit`, one "host" per project (`deps:<project>`), so
//! storage, diffs (new / resolved / escalated), scoring, KEV escalation, alerts and HTML/MD reports all work
//! exactly as for host scans. A `dependencies` row per finding feeds the Packages screen.
//!
//! "Could not check" is never "clean": unreachable OSV, an empty path, or unreadable files leave the
//! affected check out of `checks_completed`, so nothing is ever reported as resolved because of an outage.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::Result;
use time::OffsetDateTime;

use crate::deps::{Discovered, Package, CRATES, GO, NPM, PACKAGIST, PYPI, RUBYGEMS};
use crate::feeds::FeedClient;
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::osv::{self, Advisory, OsvVuln};
use crate::registry;
use crate::report::ScanReport;
use crate::scanner::HostResult;
use crate::store::{SavedScan, Store};
use crate::store_feeds::DepRow;
use crate::threat::{cmp_ver, parse_version, ThreatData};

pub const CHECK_VULN: &str = "dependency-vuln";
pub const CHECK_OUTDATED: &str = "dependency-outdated";

#[derive(Debug, Clone)]
pub struct AuditOptions {
    /// Use only the local caches; never touch the network.
    pub offline: bool,
    /// Ignore cache freshness and ask again.
    pub refresh: bool,
    /// Ask the public registries what is newest (sends package names).
    pub check_outdated: bool,
    pub cache_ttl_secs: i64,
}

impl Default for AuditOptions {
    fn default() -> Self {
        AuditOptions { offline: false, refresh: false, check_outdated: true, cache_ttl_secs: 24 * 3600 }
    }
}

pub struct ProjectInput {
    pub label: String,
    pub found: Discovered,
}

pub struct DepDraft {
    /// `Finding::key()` of the finding this row belongs to (used to inherit its true `first_seen`).
    pub finding_key: String,
    pub row: DepRow,
}

pub struct AuditOutcome {
    pub report: ScanReport,
    pub drafts: Vec<DepDraft>,
    /// Packages whose vulnerabilities could not be determined (no network and no cache).
    pub unchecked: usize,
    /// Run-wide caveats (OSV unreachable, stale cache used, ...).
    pub notes: Vec<String>,
}

pub(crate) type PkgKey = (String, String, String);

pub(crate) struct OsvAnswer {
    pub(crate) vulns: Vec<OsvVuln>,
    /// Set when the answer came from a cache older than the TTL.
    pub(crate) stale_age_secs: Option<i64>,
}

fn pkg_key(p: &Package) -> Option<PkgKey> {
    Some((p.ecosystem.clone(), p.name.clone(), p.version.clone()?))
}

pub(crate) async fn osv_phase(
    store: &mut Store,
    feeds: &FeedClient,
    keys: &BTreeSet<PkgKey>,
    opts: &AuditOptions,
    now: OffsetDateTime,
    notes: &mut Vec<String>,
) -> HashMap<PkgKey, OsvAnswer> {
    let mut answers: HashMap<PkgKey, OsvAnswer> = HashMap::new();
    let mut to_fetch: Vec<PkgKey> = Vec::new();

    let parse = |json: &str| serde_json::from_str::<Vec<OsvVuln>>(json).ok();
    for k in keys {
        match store.osv_cached(&k.0, &k.1, &k.2, now).ok().flatten() {
            Some((json, age)) if opts.offline || (!opts.refresh && age <= opts.cache_ttl_secs) => {
                if let Some(vulns) = parse(&json) {
                    answers.insert(k.clone(), OsvAnswer { vulns, stale_age_secs: (age > opts.cache_ttl_secs).then_some(age) });
                    continue;
                }
                to_fetch.push(k.clone());
            }
            _ => to_fetch.push(k.clone()),
        }
    }

    // If a fetch fails, fall back to ANY cached answer (and say how old it is) rather than to nothing.
    let fallback = |store: &Store, k: &PkgKey, answers: &mut HashMap<PkgKey, OsvAnswer>| -> bool {
        if let Some((json, age)) = store.osv_cached(&k.0, &k.1, &k.2, now).ok().flatten() {
            if let Some(vulns) = parse(&json) {
                answers.insert(k.clone(), OsvAnswer { vulns, stale_age_secs: Some(age) });
                return true;
            }
        }
        false
    };

    if opts.offline || to_fetch.is_empty() {
        return answers;
    }

    let queries: Vec<(String, String, String)> = to_fetch.clone();
    match osv::query_batch(feeds, &queries).await {
        Err(e) => {
            notes.push(format!("OSV could not be reached ({e}); using cached answers where they exist"));
            for k in &to_fetch {
                fallback(store, k, &mut answers);
            }
        }
        Ok(ids) => {
            let mut set = tokio::task::JoinSet::new();
            for (k, found) in to_fetch.iter().zip(ids) {
                if found.is_empty() {
                    let _ = store.osv_put(&k.0, &k.1, &k.2, "[]", now);
                    answers.insert(k.clone(), OsvAnswer { vulns: vec![], stale_age_secs: None });
                } else {
                    let (feeds, k) = (feeds.clone(), k.clone());
                    set.spawn(async move {
                        let r = osv::query_full(&feeds, &k.0, &k.1, &k.2).await;
                        (k, r)
                    });
                }
            }
            let mut failures = 0usize;
            while let Some(joined) = set.join_next().await {
                let Ok((k, r)) = joined else { continue };
                match r {
                    Ok(vulns) => {
                        if let Ok(json) = serde_json::to_string(&vulns) {
                            let _ = store.osv_put(&k.0, &k.1, &k.2, &json, now);
                        }
                        answers.insert(k, OsvAnswer { vulns, stale_age_secs: None });
                    }
                    Err(_) => {
                        failures += 1;
                        fallback(store, &k, &mut answers);
                    }
                }
            }
            if failures > 0 {
                notes.push(format!("OSV detail lookups failed for {failures} package(s); cached answers were used where they exist"));
            }
        }
    }
    answers
}

type LatestKey = (String, String);

/// `Some(latest)` / `None` = registry has no such package. Absent from the map = lookup failed.
async fn latest_phase(
    store: &mut Store,
    feeds: &FeedClient,
    keys: &BTreeSet<LatestKey>,
    opts: &AuditOptions,
    now: OffsetDateTime,
) -> HashMap<LatestKey, Option<String>> {
    let mut out: HashMap<LatestKey, Option<String>> = HashMap::new();
    let mut to_fetch = Vec::new();
    for k in keys {
        match store.latest_cached(&k.0, &k.1, now).ok().flatten() {
            Some((latest, age)) if opts.offline || (!opts.refresh && age <= opts.cache_ttl_secs) => {
                out.insert(k.clone(), latest);
            }
            _ => to_fetch.push(k.clone()),
        }
    }
    if opts.offline || to_fetch.is_empty() {
        return out;
    }
    let mut set = tokio::task::JoinSet::new();
    for k in to_fetch {
        let feeds = feeds.clone();
        set.spawn(async move {
            let r = registry::latest_version(&feeds, &k.0, &k.1).await;
            (k, r)
        });
    }
    while let Some(joined) = set.join_next().await {
        let Ok((k, r)) = joined else { continue };
        match r {
            Ok(latest) => {
                let _ = store.latest_put(&k.0, &k.1, latest.as_deref(), now);
                out.insert(k, latest);
            }
            Err(_) => {
                if let Some((latest, _)) = store.latest_cached(&k.0, &k.1, now).ok().flatten() {
                    out.insert(k, latest); // stale beats nothing
                }
            }
        }
    }
    out
}

fn clip(s: &str, n: usize) -> String {
    let flat: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if flat.chars().count() <= n {
        flat
    } else {
        format!("{}…", flat.chars().take(n).collect::<String>())
    }
}

fn upgrade_hint(eco: &str) -> &'static str {
    match eco {
        NPM => "Then refresh the lockfile (`npm install`, `yarn`, or `pnpm install`) and re-run your tests.",
        PYPI => "Then update your requirements/lock file (`pip install -U` / `poetry update`) and re-run your tests.",
        CRATES => "Then run `cargo update -p <crate>` (or raise the version in Cargo.toml) and re-run your tests.",
        GO => "Then run `go get <module>@<version>` and `go mod tidy`.",
        RUBYGEMS => "Then run `bundle update <gem>` and re-run your tests.",
        PACKAGIST => "Then run `composer update <package>` and re-run your tests.",
        _ => "Then regenerate the lockfile and re-run your tests.",
    }
}

struct Built {
    findings: Vec<Finding>,
    drafts: Vec<DepDraft>,
}

fn vuln_finding(project: &str, p: &Package, version: &str, adv: &Advisory, threat: &ThreatData, now: OffsetDateTime) -> (Finding, DepRow) {
    // KEV is the strongest signal: pick the KEV CVE if any, else the likeliest-exploited, else the first.
    let cve = adv
        .cves
        .iter()
        .max_by(|a, b| {
            (threat.is_kev(a), threat.epss_for(a).unwrap_or(0.0))
                .partial_cmp(&(threat.is_kev(b), threat.epss_for(b).unwrap_or(0.0)))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .cloned();
    let kev = adv.cves.iter().any(|c| threat.is_kev(c));
    let (mut severity, unknown) = match adv.severity {
        Some(s) => (s, false),
        None => (Severity::Medium, true),
    };
    if kev {
        severity = Severity::Critical;
    }

    let primary = adv.ids.first().cloned().unwrap_or_default();
    let summary = if adv.summary.trim().is_empty() { primary.clone() } else { adv.summary.clone() };
    let dev = if p.dev { " (dev dependency)" } else { "" };
    let title = clip(&format!("{} {}: {}{dev}", p.name, version, summary), 110);
    let endpoint = format!("{}:{}@{} [{primary}]", p.ecosystem, p.name, version);

    let mut note = format!("Installed {version} (from {}). ", p.source);
    if !p.exact {
        note.push_str("This version is the LOWEST the declared range allows, not necessarily what is installed (commit a lockfile for an exact answer). ");
    }
    if let Some(r) = &adv.range {
        note.push_str(&format!("Vulnerable range: {r}. "));
    }
    note.push_str(&format!("Advisories: {}. ", adv.ids.join(", ")));
    note.push_str(&match &adv.fixed {
        Some(f) => format!("Fixed in {f}."),
        None => "No fixed version is listed.".to_string(),
    });
    if let Some(c) = adv.cvss {
        note.push_str(&format!(" CVSS {c:.1}."));
    }
    if unknown {
        note.push_str(" The advisory states no usable severity, so it is treated as Medium.");
    }
    if kev {
        note.push_str(" A linked CVE is in the CISA KEV catalog: exploited in the wild.");
    }

    let remediation = match &adv.fixed {
        Some(f) => format!("Upgrade {} to >= {f}. {}", p.name, upgrade_hint(&p.ecosystem)),
        None => format!(
            "No fixed version is published for this advisory. Read the advisory ({primary}) for mitigations, or replace {}.",
            p.name
        ),
    };

    let mut f = Finding::new(CHECK_VULN, title, severity, Tier::Passive, &format!("deps:{project}"), endpoint, Evidence::new(format!("OSV {}/{}@{}", p.ecosystem, p.name, version), note, None), remediation);
    f.cve = cve;
    let row = DepRow {
        project: project.to_string(),
        ecosystem: p.ecosystem.clone(),
        name: p.name.clone(),
        version: version.to_string(),
        exact: p.exact,
        vulnerable_range: adv.range.clone(),
        fixed_version: adv.fixed.clone(),
        advisory_ids: adv.ids.clone(),
        severity,
        kev,
        latest_version: None,
        outdated: false,
        source_file: p.source.clone(),
        first_seen: now,
    };
    (f, row)
}

fn outdated_finding(project: &str, p: &Package, version: &str, latest: &str, now: OffsetDateTime) -> (Finding, DepRow) {
    let dev = if p.dev { " (dev dependency)" } else { "" };
    let f = Finding::new(
        CHECK_OUTDATED,
        format!("{} {} is outdated (latest {latest}){dev}", p.name, version),
        Severity::Info,
        Tier::Passive,
        &format!("deps:{project}"),
        format!("{}:{}@{} [outdated]", p.ecosystem, p.name, version),
        Evidence::new(
            format!("registry {}/{}", p.ecosystem, p.name),
            format!("Installed {version} (from {}); the newest stable release is {latest}. No known vulnerability affects the installed version.", p.source),
            None,
        ),
        format!("Upgrade {} to {latest} when it is compatible with your code. {}", p.name, upgrade_hint(&p.ecosystem)),
    );
    let row = DepRow {
        project: project.to_string(),
        ecosystem: p.ecosystem.clone(),
        name: p.name.clone(),
        version: version.to_string(),
        exact: true,
        vulnerable_range: None,
        fixed_version: Some(latest.to_string()),
        advisory_ids: vec![],
        severity: Severity::Info,
        kev: false,
        latest_version: Some(latest.to_string()),
        outdated: true,
        source_file: p.source.clone(),
        first_seen: now,
    };
    (f, row)
}

pub async fn run_audit(store: &mut Store, feeds: &FeedClient, projects: Vec<ProjectInput>, threat: &ThreatData, opts: &AuditOptions) -> Result<AuditOutcome> {
    let now = OffsetDateTime::now_utc();
    let started = now;
    let mut notes: Vec<String> = Vec::new();

    let osv_keys: BTreeSet<PkgKey> = projects.iter().flat_map(|p| p.found.packages.iter().filter_map(pkg_key)).collect();
    let osv = osv_phase(store, feeds, &osv_keys, opts, now, &mut notes).await;

    let latest_keys: BTreeSet<LatestKey> = if opts.check_outdated {
        projects.iter().flat_map(|p| p.found.packages.iter().filter(|x| x.exact).map(|x| (x.ecosystem.clone(), x.name.clone()))).collect()
    } else {
        BTreeSet::new()
    };
    let latest = latest_phase(store, feeds, &latest_keys, opts, now).await;

    let mut hosts = Vec::new();
    let mut all_drafts = Vec::new();
    let mut unchecked_total = 0usize;
    let mut stale_oldest: Option<i64> = None;

    for proj in &projects {
        let mut built = Built { findings: vec![], drafts: vec![] };
        let mut unchecked = 0usize;
        let mut latest_failed = 0usize;
        let mut errors: Vec<String> = Vec::new();
        let mut host_notes: Vec<String> = proj.found.notes.clone();

        for p in &proj.found.packages {
            let Some(key) = pkg_key(p) else { continue };
            let version = key.2.clone();
            let advisories = match osv.get(&key) {
                Some(a) => {
                    if let Some(age) = a.stale_age_secs {
                        stale_oldest = Some(stale_oldest.map_or(age, |o| o.max(age)));
                    }
                    osv::advisories_for(&p.ecosystem, &p.name, &version, &a.vulns)
                }
                None => {
                    unchecked += 1;
                    continue;
                }
            };
            for adv in &advisories {
                let (f, row) = vuln_finding(&proj.label, p, &version, adv, threat, now);
                built.drafts.push(DepDraft { finding_key: f.key(), row });
                built.findings.push(f);
            }

            // merely outdated: only for exact versions with no known vulnerability
            if opts.check_outdated && p.exact && advisories.is_empty() {
                match latest.get(&(p.ecosystem.clone(), p.name.clone())) {
                    Some(Some(l)) if cmp_ver(&parse_version(l), &parse_version(&version)).is_gt() => {
                        let (f, row) = outdated_finding(&proj.label, p, &version, l, now);
                        built.drafts.push(DepDraft { finding_key: f.key(), row });
                        built.findings.push(f);
                    }
                    Some(_) => {} // up to date, or not on the public registry (private package)
                    None => latest_failed += 1,
                }
            }
        }

        let mut completed = Vec::new();
        let mut skipped = Vec::new();
        let mut reachable = true;
        if proj.found.packages.is_empty() && proj.found.unresolved.is_empty() {
            // an empty or mistyped path must never look like "everything was fixed"
            reachable = false;
            errors.push("no supported dependency files were found in this path".to_string());
        } else {
            if unchecked == 0 {
                completed.push(CHECK_VULN.to_string());
            } else {
                errors.push(format!("{CHECK_VULN}: {unchecked} package(s) could not be checked (no network and no cached answer), so nothing is reported as fixed"));
            }
            if !opts.check_outdated {
                skipped.push(format!("{CHECK_OUTDATED} (disabled)"));
            } else if latest_failed == 0 && !opts.offline {
                completed.push(CHECK_OUTDATED.to_string());
            } else if opts.offline {
                skipped.push(format!("{CHECK_OUTDATED} (offline)"));
            } else {
                errors.push(format!("{CHECK_OUTDATED}: {latest_failed} registry lookup(s) failed"));
            }
        }
        if !proj.found.unresolved.is_empty() {
            let names: Vec<String> = proj.found.unresolved.iter().take(8).map(|p| p.name.clone()).collect();
            host_notes.push(format!(
                "{} package(s) name no usable version and were not checked: {}{}. Pin versions (a lockfile) to include them.",
                proj.found.unresolved.len(),
                names.join(", "),
                if proj.found.unresolved.len() > 8 { ", ..." } else { "" }
            ));
        }
        host_notes.push(format!("{} package(s) from {} file(s)", proj.found.packages.len(), proj.found.files.len()));

        unchecked_total += unchecked;
        all_drafts.extend(built.drafts);
        hosts.push(HostResult {
            host: format!("deps:{}", proj.label),
            reachable,
            skipped_checks: skipped,
            errors,
            checks_completed: completed,
            notes: host_notes,
            manual_review: vec![], // a project is not a site: the web checklist does not apply
            findings: built.findings,
        });
    }

    if let Some(age) = stale_oldest {
        notes.push(format!("some answers came from a cache {} old (OSV was not asked again)", human_age(age)));
    }
    let report = ScanReport::new("audit", started, hosts, vec![]);
    Ok(AuditOutcome { report, drafts: all_drafts, unchecked: unchecked_total, notes })
}

fn human_age(secs: i64) -> String {
    match secs {
        s if s < 3600 => format!("{} minutes", (s / 60).max(1)),
        s if s < 172_800 => format!("{} hours", s / 3600),
        s => format!("{} days", s / 86_400),
    }
}

/// Record the audit (history, diff, ages) and its `dependencies` rows.
pub fn save_audit(store: &mut Store, outcome: &mut AuditOutcome) -> Result<SavedScan> {
    let saved = store.save_scan_with(&mut outcome.report, None)?;
    let ages: BTreeMap<String, OffsetDateTime> = outcome.report.findings().map(|f| (f.key(), f.first_seen)).collect();
    let rows: Vec<DepRow> = outcome
        .drafts
        .iter()
        .map(|d| {
            let mut r = d.row.clone();
            if let Some(t) = ages.get(&d.finding_key) {
                r.first_seen = *t;
            }
            r
        })
        .collect();
    store.save_dependencies(saved.id, &rows)?;
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(eco: &str, name: &str, version: &str, exact: bool) -> Package {
        Package { ecosystem: eco.into(), name: name.into(), version: Some(version.into()), exact, dev: false, source: "package-lock.json".into() }
    }

    fn adv(fixed: Option<&str>, sev: Option<Severity>, cves: &[&str]) -> Advisory {
        Advisory {
            ids: std::iter::once("GHSA-test-0001".to_string()).chain(cves.iter().map(|c| c.to_string())).collect(),
            cves: cves.iter().map(|c| c.to_string()).collect(),
            summary: "Prototype pollution".into(),
            severity: sev,
            cvss: Some(7.5),
            fixed: fixed.map(String::from),
            range: Some(">= 4.0.0, < 4.17.21".into()),
        }
    }

    #[test]
    fn vulnerable_finding_carries_the_package_range_fix_and_a_concrete_command() {
        let now = OffsetDateTime::now_utc();
        let (f, row) = vuln_finding("web", &pkg(NPM, "lodash", "4.17.15", true), "4.17.15", &adv(Some("4.17.21"), Some(Severity::High), &["CVE-2099-0001"]), &ThreatData::default(), now);
        assert_eq!(f.check_id, CHECK_VULN);
        assert_eq!(f.host, "deps:web");
        assert_eq!(f.endpoint, "npm:lodash@4.17.15 [GHSA-test-0001]");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.cve.as_deref(), Some("CVE-2099-0001"));
        assert!(f.remediation.contains("Upgrade lodash to >= 4.17.21") && f.remediation.contains("npm install"));
        assert!(f.evidence.note.contains(">= 4.0.0, < 4.17.21") && f.evidence.note.contains("Fixed in 4.17.21") && f.evidence.note.contains("GHSA-test-0001"));
        assert_eq!((row.fixed_version.as_deref(), row.severity, row.kev), (Some("4.17.21"), Severity::High, false));
    }

    #[test]
    fn kev_forces_critical_and_selects_the_kev_cve() {
        let mut t = ThreatData::default();
        t.kev.insert("CVE-2099-0002".into(), Default::default());
        let (f, row) = vuln_finding("web", &pkg(NPM, "x", "1.0.0", true), "1.0.0", &adv(Some("1.0.1"), Some(Severity::Low), &["CVE-2099-0001", "CVE-2099-0002"]), &t, OffsetDateTime::now_utc());
        assert_eq!(f.severity, Severity::Critical, "KEV overrides the advisory's own severity");
        assert_eq!(f.cve.as_deref(), Some("CVE-2099-0002"), "the KEV alias is the one that scores");
        assert!(row.kev && f.evidence.note.contains("KEV"));
    }

    #[test]
    fn epss_picks_among_non_kev_aliases() {
        let mut t = ThreatData::default();
        t.epss.insert("CVE-2099-0002".into(), 0.9);
        t.epss.insert("CVE-2099-0001".into(), 0.1);
        let (f, _) = vuln_finding("p", &pkg(NPM, "x", "1.0.0", true), "1.0.0", &adv(None, Some(Severity::Low), &["CVE-2099-0001", "CVE-2099-0002"]), &t, OffsetDateTime::now_utc());
        assert_eq!(f.cve.as_deref(), Some("CVE-2099-0002"));
    }

    #[test]
    fn unknown_severity_is_medium_and_says_so_and_no_fix_is_stated_plainly() {
        let (f, _) = vuln_finding("p", &pkg(CRATES, "time", "0.1.43", true), "0.1.43", &adv(None, None, &[]), &ThreatData::default(), OffsetDateTime::now_utc());
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.evidence.note.contains("treated as Medium"));
        assert!(f.remediation.contains("No fixed version is published"));
        assert!(f.cve.is_none());
    }

    #[test]
    fn range_only_versions_are_flagged_as_the_lowest_allowed() {
        let (f, row) = vuln_finding("p", &pkg(NPM, "lodash", "4.0.0", false), "4.0.0", &adv(Some("4.17.21"), Some(Severity::High), &[]), &ThreatData::default(), OffsetDateTime::now_utc());
        assert!(f.evidence.note.contains("LOWEST the declared range allows"));
        assert!(!row.exact);
    }

    #[test]
    fn outdated_is_info_and_says_it_is_not_vulnerable() {
        let (f, row) = outdated_finding("web", &pkg(NPM, "lodash", "4.17.15", true), "4.17.15", "4.18.1", OffsetDateTime::now_utc());
        assert_eq!((f.severity, f.check_id.as_str()), (Severity::Info, CHECK_OUTDATED));
        assert!(f.title.contains("latest 4.18.1") && f.evidence.note.contains("No known vulnerability"));
        assert!(row.outdated && row.latest_version.as_deref() == Some("4.18.1"));
    }

    #[test]
    fn titles_are_clipped_and_control_characters_removed() {
        let mut a = adv(None, Some(Severity::Low), &[]);
        a.summary = format!("evil\n\u{1b}[31m{}", "x".repeat(300));
        let (f, _) = vuln_finding("p", &pkg(NPM, "n", "1.0.0", true), "1.0.0", &a, &ThreatData::default(), OffsetDateTime::now_utc());
        assert!(f.title.chars().count() <= 111 && !f.title.contains('\n') && !f.title.contains('\u{1b}'));
    }
}
