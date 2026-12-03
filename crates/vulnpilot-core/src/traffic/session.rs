//! Turning what Traffic saw into Findings, so they sit next to scan results for each website.
//!
//! Rules that keep this honest:
//! * Traffic findings use their own check ids (`traffic-*`), so a scan never resolves them and they never resolve
//!   a scan's findings.
//! * A per-page traffic finding is marked fixed only when that same page (or cookie) was seen again in this
//!   session without the problem. Anything not seen again is carried forward unchanged.
//! * Site-wide traffic findings are only replaced when seen again, never silently dropped.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;

use super::capture::{Entry, Issue};
use crate::model::{Evidence, Finding, Tier};
use crate::report::ScanReport;
use crate::scanner::HostResult;
use crate::scope::Scope;
use crate::store::Store;
use crate::threat::ThreatData;

pub const SITE_WIDE: &str = "(pages you browsed)";

fn endpoint(e: &Entry, i: &Issue) -> String {
    if i.check == "traffic-cookies" {
        let name = i.title.split('\'').nth(1).unwrap_or("?");
        return format!("cookie {name}");
    }
    if i.per_site { SITE_WIDE.into() } else { e.path.split('?').next().unwrap_or("/").to_string() }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Saved {
    pub scan_id: Option<i64>,
    pub sites: usize,
    pub new: usize,
    pub resolved: usize,
    pub open: usize,
}

/// Save the session's issues as a `traffic` run. Returns `None` when nothing in scope was recorded.
pub fn save_findings(store: &mut Store, scope: &Scope, entries: &[Entry]) -> Result<Option<Saved>> {
    let mut by_site: BTreeMap<String, Vec<&Entry>> = BTreeMap::new();
    for e in entries {
        if scope.find_host(&e.site()).is_some() {
            by_site.entry(e.site()).or_default().push(e);
        }
    }
    if by_site.is_empty() {
        return Ok(None);
    }
    let started = entries.iter().map(|e| e.at.as_str()).min().and_then(|a| time::OffsetDateTime::parse(a, &time::format_description::well_known::Rfc3339).ok()).unwrap_or_else(time::OffsetDateTime::now_utc);
    let mut hosts = Vec::new();
    for (site, list) in &by_site {
        // what this session found
        let mut found: BTreeMap<(String, String), Finding> = BTreeMap::new();
        let mut observed: BTreeSet<String> = BTreeSet::new();
        for e in list {
            observed.insert(e.path.split('?').next().unwrap_or("/").to_string());
            for (k, v) in &e.resp_headers {
                if k.eq_ignore_ascii_case("set-cookie") {
                    if let Some(n) = v.split('=').next() {
                        observed.insert(format!("cookie {}", n.trim()));
                    }
                }
            }
            for i in &e.issues {
                let ep = endpoint(e, i);
                found.entry((i.check.clone(), ep.clone())).or_insert_with(|| {
                    let mut f = Finding::new(&i.check, i.title.clone(), i.severity, Tier::Passive, site, &ep, Evidence::new(format!("{} {}://{}{} (seen while browsing)", e.method, e.scheme, site, e.path), i.detail.clone(), None), i.fix.clone());
                    f.title = i.title.clone();
                    f
                });
            }
        }
        // carry forward what was open before and not re-checked in this session
        let before = store.current_for_host(site)?;
        let mut checks: BTreeSet<String> = found.keys().map(|(c, _)| c.clone()).collect();
        for (check, prev) in before.iter().filter(|(c, _)| c.starts_with("traffic-")) {
            checks.insert(check.clone());
            for f in prev {
                let key = (f.check_id.clone(), f.endpoint.clone());
                let rechecked = f.endpoint != SITE_WIDE && observed.contains(&f.endpoint);
                if !found.contains_key(&key) && !rechecked {
                    found.insert(key, f.clone());
                }
            }
        }
        hosts.push(HostResult {
            host: site.clone(),
            reachable: true,
            skipped_checks: vec![],
            errors: vec![],
            checks_completed: checks.into_iter().collect(),
            notes: vec![format!("{} request(s) seen while browsing", list.len())],
            manual_review: vec![],
            findings: found.into_values().collect(),
        });
    }
    let threat = ThreatData::default().merge(store.threat_data().unwrap_or_default());
    let mut report = ScanReport::new("traffic", started, hosts, vec![]);
    report.scoring_note = crate::scoring::score_hosts(scope, &threat, &mut report.hosts);
    let saved = store.save_scan(&mut report, scope)?;
    Ok(Some(Saved {
        scan_id: Some(saved.id),
        sites: by_site.len(),
        new: saved.diff.new_findings().len(),
        resolved: saved.diff.resolved_findings().len(),
        open: report.findings().count(),
    }))
}
