//! Diffing a scan against history: new, resolved, escalated and still-open findings.
//!
//! The hard part is not mistaking "we could not look" for "it is fixed". So baselines are tracked
//! per host AND per check: a finding is only `resolved` when the check that produces it completed
//! this time and no longer reports it. An unreachable host, a failed check, a stopped scan, or an
//! active check that was skipped never resolves anything.
//!
//! Findings keep their age across gaps like that: a finding is compared with the most recent scan in
//! which its check completed on its host, and inherits that `first_seen`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::model::{Finding, Severity};

/// What one host's scan produced, as far as the diff cares.
#[derive(Debug, Clone)]
pub struct HostSnapshot {
    pub host: String,
    pub reachable: bool,
    pub checks_completed: Vec<String>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Escalation {
    pub finding: Finding,
    pub from: Severity,
    /// The CVE newly appeared in the KEV catalog.
    pub became_kev: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostDiff {
    pub host: String,
    /// False when the host was unreachable: nothing about it could be compared.
    pub assessed: bool,
    /// No earlier scan of this host: everything is "new" (a baseline, not a change).
    pub first_scan: bool,
    pub new: Vec<Finding>,
    pub resolved: Vec<Finding>,
    pub escalated: Vec<Escalation>,
    pub still_open: Vec<Finding>,
    /// Earlier findings whose check did not complete this time (so not proven fixed).
    pub unverified: Vec<Finding>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanDiff {
    pub scan_id: i64,
    pub hosts: Vec<HostDiff>,
}

impl ScanDiff {
    pub fn new_findings(&self) -> Vec<&Finding> {
        self.hosts.iter().flat_map(|h| h.new.iter()).collect()
    }
    pub fn resolved_findings(&self) -> Vec<&Finding> {
        self.hosts.iter().flat_map(|h| h.resolved.iter()).collect()
    }
    pub fn escalations(&self) -> Vec<&Escalation> {
        self.hosts.iter().flat_map(|h| h.escalated.iter()).collect()
    }
    pub fn still_open_findings(&self) -> Vec<&Finding> {
        self.hosts.iter().flat_map(|h| h.still_open.iter()).collect()
    }
    pub fn not_assessed(&self) -> Vec<&str> {
        self.hosts.iter().filter(|h| !h.assessed).map(|h| h.host.as_str()).collect()
    }
}

/// Baseline for one host: for each check, the findings from the latest earlier scan in which that
/// check completed. A check absent from the map has never completed on this host before.
pub type Baseline = BTreeMap<String, Vec<Finding>>;

/// Give every current finding the `first_seen` of its baseline twin (matched by check+host+endpoint).
pub fn carry_first_seen(current: &mut [Finding], baseline: &Baseline) {
    for f in current.iter_mut() {
        if let Some(old) = baseline.get(&f.check_id).and_then(|b| b.iter().find(|o| o.key() == f.key())) {
            f.first_seen = old.first_seen;
        }
    }
}

pub fn diff_host(cur: &HostSnapshot, baseline: &Baseline) -> HostDiff {
    let mut d = HostDiff { host: cur.host.clone(), assessed: cur.reachable, ..Default::default() };
    if !cur.reachable {
        return d;
    }
    let completed: BTreeSet<&str> = cur.checks_completed.iter().map(String::as_str).collect();
    d.first_scan = baseline.is_empty();

    // Current findings, judged against their own check's baseline.
    for f in &cur.findings {
        let twin = baseline.get(&f.check_id).and_then(|b| b.iter().find(|o| o.key() == f.key()));
        match twin {
            None => d.new.push(f.clone()),
            Some(old) => {
                let became_kev = f.kev && !old.kev;
                if f.severity > old.severity || became_kev {
                    d.escalated.push(Escalation { finding: f.clone(), from: old.severity, became_kev });
                } else {
                    d.still_open.push(f.clone());
                }
            }
        }
    }

    // Baseline findings that are gone: resolved only if their check completed this time.
    let now: BTreeSet<String> = cur.findings.iter().map(|f| f.key()).collect();
    for (check, old_findings) in baseline {
        for old in old_findings {
            if now.contains(&old.key()) {
                continue;
            }
            if completed.contains(check.as_str()) {
                d.resolved.push(old.clone());
            } else {
                d.unverified.push(old.clone());
            }
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Evidence, Tier};
    use time::OffsetDateTime;

    fn f(check: &str, endpoint: &str, sev: Severity) -> Finding {
        Finding::new(check, "t", sev, Tier::Passive, "h", endpoint, Evidence::new("r", "n", None), "fix")
    }

    fn snap(findings: Vec<Finding>, completed: &[&str]) -> HostSnapshot {
        HostSnapshot { host: "h".into(), reachable: true, checks_completed: completed.iter().map(|s| s.to_string()).collect(), findings }
    }

    fn base(items: Vec<Finding>) -> Baseline {
        let mut b = Baseline::new();
        for i in items {
            b.entry(i.check_id.clone()).or_default().push(i);
        }
        b
    }

    #[test]
    fn first_scan_everything_is_new_and_flagged_as_baseline() {
        let d = diff_host(&snap(vec![f("a", "/1", Severity::High)], &["a"]), &Baseline::new());
        assert!(d.first_scan && d.assessed);
        assert_eq!(d.new.len(), 1);
        assert!(d.resolved.is_empty() && d.still_open.is_empty());
    }

    #[test]
    fn new_resolved_and_still_open() {
        let b = base(vec![f("a", "/keep", Severity::Low), f("a", "/gone", Severity::Low)]);
        let cur = snap(vec![f("a", "/keep", Severity::Low), f("a", "/fresh", Severity::Low)], &["a"]);
        let d = diff_host(&cur, &b);
        assert_eq!(d.new.iter().map(|x| x.endpoint.as_str()).collect::<Vec<_>>(), vec!["/fresh"]);
        assert_eq!(d.resolved.iter().map(|x| x.endpoint.as_str()).collect::<Vec<_>>(), vec!["/gone"]);
        assert_eq!(d.still_open.len(), 1);
        assert!(!d.first_scan);
    }

    #[test]
    fn severity_increase_is_an_escalation_decrease_is_not() {
        let b = base(vec![f("a", "/x", Severity::Medium), f("a", "/y", Severity::High)]);
        let cur = snap(vec![f("a", "/x", Severity::High), f("a", "/y", Severity::Low)], &["a"]);
        let d = diff_host(&cur, &b);
        assert_eq!(d.escalated.len(), 1);
        assert_eq!(d.escalated[0].from, Severity::Medium);
        assert!(!d.escalated[0].became_kev);
        assert_eq!(d.still_open.len(), 1, "a downgrade is still open, not an escalation");
    }

    #[test]
    fn becoming_kev_is_an_escalation_even_at_the_same_severity() {
        let b = base(vec![f("a", "/x", Severity::High)]);
        let mut now = f("a", "/x", Severity::High);
        now.kev = true;
        let d = diff_host(&snap(vec![now], &["a"]), &b);
        assert_eq!(d.escalated.len(), 1);
        assert!(d.escalated[0].became_kev);
    }

    #[test]
    fn unreachable_host_resolves_nothing() {
        let b = base(vec![f("a", "/x", Severity::High)]);
        let cur = HostSnapshot { host: "h".into(), reachable: false, checks_completed: vec![], findings: vec![] };
        let d = diff_host(&cur, &b);
        assert!(!d.assessed);
        assert!(d.resolved.is_empty() && d.new.is_empty());
    }

    #[test]
    fn a_check_that_did_not_complete_cannot_resolve_its_findings() {
        let b = base(vec![f("a", "/x", Severity::High), f("b", "/y", Severity::High)]);
        // check a ran fine and found nothing; check b timed out (not in completed)
        let d = diff_host(&snap(vec![], &["a"]), &b);
        assert_eq!(d.resolved.len(), 1);
        assert_eq!(d.resolved[0].check_id, "a");
        assert_eq!(d.unverified.len(), 1);
        assert_eq!(d.unverified[0].check_id, "b");
    }

    #[test]
    fn a_check_with_no_history_reports_its_findings_as_new() {
        let b = base(vec![f("a", "/x", Severity::Low)]);
        let d = diff_host(&snap(vec![f("a", "/x", Severity::Low), f("newcheck", "/z", Severity::Medium)], &["a", "newcheck"]), &b);
        assert_eq!(d.new.len(), 1);
        assert_eq!(d.new[0].check_id, "newcheck");
        assert!(!d.first_scan, "host has history; only the check is new");
    }

    #[test]
    fn age_is_inherited_from_the_baseline_twin_only() {
        let mut old = f("a", "/x", Severity::Low);
        old.first_seen = OffsetDateTime::UNIX_EPOCH;
        let b = base(vec![old]);
        let mut cur = vec![f("a", "/x", Severity::Low), f("a", "/other", Severity::Low)];
        carry_first_seen(&mut cur, &b);
        assert_eq!(cur[0].first_seen, OffsetDateTime::UNIX_EPOCH);
        assert_ne!(cur[1].first_seen, OffsetDateTime::UNIX_EPOCH);
    }

    #[test]
    fn aggregate_accessors() {
        let b = base(vec![f("a", "/gone", Severity::Low)]);
        let d = diff_host(&snap(vec![f("a", "/new", Severity::High)], &["a"]), &b);
        let sd = ScanDiff { scan_id: 1, hosts: vec![d, HostDiff { host: "down".into(), assessed: false, ..Default::default() }] };
        assert_eq!(sd.new_findings().len(), 1);
        assert_eq!(sd.resolved_findings().len(), 1);
        assert_eq!(sd.not_assessed(), vec!["down"]);
    }
}
