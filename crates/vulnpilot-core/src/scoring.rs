//! Scoring: one comparable number so findings rank into a "fix first" list.
//!
//! ```text
//! score = base[severity] x exposure_factor x sensitivity_factor x exploit_factor
//!   base        Critical 10, High 7.5, Medium 5, Low 2.5, Info 1
//!   exposure    internet 1.0, internal 0.5
//!   sensitivity high 1.2, medium 1.0, low 0.8
//!   exploit     KEV member 1.5; else 1 + EPSS; else 1.0
//! ```
//! KEV overrides everything: a finding whose CVE is in KEV ranks above every non-KEV finding,
//! whatever its score, and is labelled "fix ASAP: exploited in the wild".

use crate::model::{Finding, Severity};
use crate::scanner::HostResult;
use crate::scope::{Exposure, HostEntry, Scope, Sensitivity};
use crate::threat::ThreatData;

pub const KEV_LABEL: &str = "fix ASAP: exploited in the wild";

pub fn base(sev: Severity) -> f32 {
    match sev {
        Severity::Critical => 10.0,
        Severity::High => 7.5,
        Severity::Medium => 5.0,
        Severity::Low => 2.5,
        Severity::Info => 1.0,
    }
}

pub fn exposure_factor(e: Exposure) -> f32 {
    match e {
        Exposure::Internet => 1.0,
        Exposure::Internal => 0.5,
    }
}

pub fn sensitivity_factor(s: Sensitivity) -> f32 {
    match s {
        Sensitivity::High => 1.2,
        Sensitivity::Medium => 1.0,
        Sensitivity::Low => 0.8,
    }
}

/// `Some(kev)`: KEV member. `epss`: probability 0..1.
pub fn exploit_factor(kev: bool, epss: Option<f32>) -> f32 {
    if kev {
        1.5
    } else if let Some(e) = epss {
        1.0 + e.clamp(0.0, 1.0)
    } else {
        1.0
    }
}

fn round1(x: f32) -> f32 {
    (x * 10.0).round() / 10.0
}

/// Score one finding in place. `host` supplies exposure and data sensitivity (defaults if unknown).
pub fn score_finding(f: &mut Finding, host: Option<&HostEntry>, threat: &ThreatData) {
    let (exposure, sensitivity) = host.map(|h| (h.exposure, h.data_sensitivity)).unwrap_or_default();
    let (mut kev, mut epss) = (false, None);
    if let Some(cve) = &f.cve {
        kev = threat.is_kev(cve);
        epss = threat.epss_for(cve);
    }
    f.kev = kev;
    f.epss = epss;
    f.score = round1(base(f.severity) * exposure_factor(exposure) * sensitivity_factor(sensitivity) * exploit_factor(kev, epss));
}

/// Score every finding of every host. Returns a note when exploit data is missing.
pub fn score_hosts(scope: &Scope, threat: &ThreatData, hosts: &mut [HostResult]) -> Option<String> {
    score_hosts_with(Some(scope), threat, hosts)
}

/// Same, for results that have no scope entry (dependency audits): exposure and sensitivity default to
/// internet / medium (factor 1.0).
pub fn score_hosts_with(scope: Option<&Scope>, threat: &ThreatData, hosts: &mut [HostResult]) -> Option<String> {
    for h in hosts.iter_mut() {
        let entry = scope.and_then(|s| s.find_host(&h.host));
        for f in h.findings.iter_mut() {
            score_finding(f, entry, threat);
        }
    }
    threat.lacks_exploit_data().then(|| {
        "No KEV/EPSS data loaded: scores use severity, exposure and data sensitivity only, and no finding \
         can be flagged as exploited in the wild. Run `sync` (Phase 3) to load the CISA KEV catalog and EPSS."
            .to_string()
    })
}

/// Ranked "fix first" order: KEV first, then score, then severity, then stable by host/endpoint/title.
pub fn rank<'a>(findings: impl IntoIterator<Item = &'a Finding>) -> Vec<&'a Finding> {
    let mut v: Vec<&Finding> = findings.into_iter().collect();
    v.sort_by(|a, b| {
        b.kev
            .cmp(&a.kev)
            .then(b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal))
            .then(b.severity.cmp(&a.severity))
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.endpoint.cmp(&b.endpoint))
            .then_with(|| a.title.cmp(&b.title))
    });
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Evidence, Tier};
    use crate::threat::KevInfo;

    fn finding(sev: Severity, cve: Option<&str>) -> Finding {
        let mut f = Finding::new("c", "t", sev, Tier::Passive, "h", "/", Evidence::new("r", "n", None), "r");
        f.cve = cve.map(String::from);
        f
    }

    fn host(exp: Exposure, sens: Sensitivity) -> HostEntry {
        let y = format!(
            "hosts:\n  - host: h.test\n    exposure: {}\n    data_sensitivity: {}\n",
            if exp == Exposure::Internet { "internet" } else { "internal" },
            match sens {
                Sensitivity::High => "high",
                Sensitivity::Medium => "medium",
                Sensitivity::Low => "low",
            }
        );
        Scope::from_yaml_str(&y).unwrap().hosts[0].clone()
    }

    #[test]
    fn formula_matches_the_spec() {
        let t = ThreatData::default();
        let mut f = finding(Severity::High, None);
        score_finding(&mut f, Some(&host(Exposure::Internet, Sensitivity::High)), &t);
        assert_eq!(f.score, 9.0); // 7.5 * 1.0 * 1.2 * 1.0
        score_finding(&mut f, Some(&host(Exposure::Internal, Sensitivity::Low)), &t);
        assert_eq!(f.score, 3.0); // 7.5 * 0.5 * 0.8
        score_finding(&mut f, Some(&host(Exposure::Internet, Sensitivity::Medium)), &t);
        assert_eq!(f.score, 7.5);
    }

    #[test]
    fn epss_and_kev_multiply() {
        let mut t = ThreatData::default();
        t.epss.insert("CVE-1".into(), 0.4);
        t.kev.insert("CVE-2".into(), KevInfo::default());
        let h = host(Exposure::Internet, Sensitivity::Medium);

        let mut f = finding(Severity::Medium, Some("CVE-1"));
        score_finding(&mut f, Some(&h), &t);
        assert_eq!(f.score, 7.0); // 5 * 1.4
        assert!(!f.kev && f.epss == Some(0.4));

        let mut f = finding(Severity::Medium, Some("CVE-2"));
        score_finding(&mut f, Some(&h), &t);
        assert_eq!(f.score, 7.5); // 5 * 1.5
        assert!(f.kev);
    }

    #[test]
    fn kev_outranks_everything_even_a_lower_score() {
        let mut t = ThreatData::default();
        t.kev.insert("CVE-9".into(), KevInfo::default());
        let h = host(Exposure::Internal, Sensitivity::Low);
        let mut low_kev = finding(Severity::Low, Some("CVE-9")); // 2.5*0.5*0.8*1.5 = 1.5
        let mut crit = finding(Severity::Critical, None); // 10*0.5*0.8 = 4.0
        score_finding(&mut low_kev, Some(&h), &t);
        score_finding(&mut crit, Some(&h), &t);
        assert!(low_kev.score < crit.score);
        let ranked = rank([&crit, &low_kev]);
        assert!(ranked[0].kev, "KEV must be first");
    }

    #[test]
    fn rank_is_deterministic_and_score_descending() {
        let t = ThreatData::default();
        let h = host(Exposure::Internet, Sensitivity::Medium);
        let mut a = finding(Severity::Low, None);
        let mut b = finding(Severity::High, None);
        let mut c = finding(Severity::Medium, None);
        for f in [&mut a, &mut b, &mut c] {
            score_finding(f, Some(&h), &t);
        }
        let r: Vec<Severity> = rank([&a, &b, &c]).iter().map(|f| f.severity).collect();
        assert_eq!(r, vec![Severity::High, Severity::Medium, Severity::Low]);
    }

    #[test]
    fn missing_data_falls_back_and_says_so() {
        let scope = Scope::from_yaml_str("hosts:\n  - host: h.test\n").unwrap();
        let mut hosts = vec![HostResult {
            host: "h.test".into(),
            reachable: true,
            skipped_checks: vec![],
            errors: vec![],
            checks_completed: vec![],
            notes: vec![],
            manual_review: vec![],
            findings: vec![finding(Severity::High, Some("CVE-1"))],
        }];
        let note = score_hosts(&scope, &ThreatData::default(), &mut hosts);
        assert!(note.unwrap().contains("No KEV/EPSS data"));
        assert_eq!(hosts[0].findings[0].score, 7.5);
        assert!(!hosts[0].findings[0].kev);
        let mut t = ThreatData::default();
        t.kev.insert("CVE-1".into(), KevInfo::default());
        assert!(score_hosts(&scope, &t, &mut hosts).is_none());
        assert!(hosts[0].findings[0].kev);
    }
}
