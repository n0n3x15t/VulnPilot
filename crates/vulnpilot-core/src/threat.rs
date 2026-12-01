//! Local threat data: KEV membership, EPSS scores and a CVE list used by `software-fingerprint`.
//!
//! Phase 1 reads this from a local JSON file. Phase 3's `sync` will populate KEV and EPSS from the
//! CISA / FIRST feeds. When the file is absent the scanner still works: scoring falls back to
//! severity (+ exposure and sensitivity) and the report says so.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::model::Severity;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KevInfo {
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub date_added: Option<String>,
    #[serde(default)]
    pub due_date: Option<String>,
    #[serde(default)]
    pub required_action: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    /// CISA lists known ransomware-campaign use.
    #[serde(default)]
    pub ransomware: bool,
}

/// A vulnerable range of one product: `introduced <= version < fixed`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveRecord {
    pub id: String,
    /// Normalized product key, e.g. `apache-httpd`, `nginx`, `php`, `wordpress`, `wp-plugin:akismet`.
    pub product: String,
    #[serde(default)]
    pub introduced: Option<String>,
    #[serde(default)]
    pub fixed: Option<String>,
    pub severity: Severity,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThreatData {
    #[serde(default)]
    pub kev: BTreeMap<String, KevInfo>,
    #[serde(default)]
    pub epss: BTreeMap<String, f32>,
    #[serde(default)]
    pub cves: Vec<CveRecord>,
}

const SEED: &str = include_str!("../data/cve-seed.json");

impl ThreatData {
    pub fn load(path: &Path) -> Result<ThreatData> {
        match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s).with_context(|| format!("invalid threat data {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ThreatData::default()),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    /// A tiny bundled CVE list (regression/demo coverage only). Real coverage comes from `sync`
    /// (Phase 3), OSV and Nuclei (Phase 4); absence of a record here never means "not vulnerable".
    pub fn seed() -> ThreatData {
        ThreatData { cves: serde_json::from_str(SEED).expect("bundled seed is valid"), ..Default::default() }
    }

    /// Add seed CVEs that the loaded data does not already have.
    pub fn with_seed(mut self) -> ThreatData {
        for r in ThreatData::seed().cves {
            if !self.cves.iter().any(|c| c.id == r.id && c.product == r.product) {
                self.cves.push(r);
            }
        }
        self
    }

    /// Layer `other` on top: its KEV/EPSS entries win, its CVE records are added.
    pub fn merge(mut self, other: ThreatData) -> ThreatData {
        self.kev.extend(other.kev);
        self.epss.extend(other.epss);
        for r in other.cves {
            if !self.cves.iter().any(|c| c.id == r.id && c.product == r.product) {
                self.cves.push(r);
            }
        }
        self
    }

    pub fn is_kev(&self, cve: &str) -> bool {
        self.kev.contains_key(&cve.to_ascii_uppercase())
    }

    pub fn epss_for(&self, cve: &str) -> Option<f32> {
        self.epss.get(&cve.to_ascii_uppercase()).copied()
    }

    /// True when neither KEV nor EPSS data is loaded (scoring falls back to severity only).
    pub fn lacks_exploit_data(&self) -> bool {
        self.kev.is_empty() && self.epss.is_empty()
    }

    /// CVE records for `product` whose range contains `version`.
    pub fn matching(&self, product: &str, version: &str) -> Vec<&CveRecord> {
        let v = parse_version(version);
        if v.is_empty() {
            return vec![];
        }
        self.cves
            .iter()
            .filter(|c| c.product == product)
            .filter(|c| {
                let after_intro = c.introduced.as_deref().map(parse_version).is_none_or(|i| cmp_ver(&v, &i).is_ge());
                let before_fix = c.fixed.as_deref().map(parse_version).is_none_or(|f| cmp_ver(&v, &f).is_lt());
                after_intro && before_fix
            })
            .collect()
    }
}

/// `2.4.49` -> `[2,4,49]`. The version ends at the first `-`, `+`, `~` or space, so distro revisions
/// and pre-release tags (`2.4.49-1ubuntu3`, `2.4.50-rc1`) do not become extra components.
pub fn parse_version(s: &str) -> Vec<u64> {
    let s = s.trim().trim_start_matches(['v', 'V']);
    let core = s.split(['-', '+', '~', ' ']).next().unwrap_or("");
    let mut out = Vec::new();
    for seg in core.split(['.', '_']) {
        let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
        let Ok(n) = digits.parse::<u64>() else { break };
        out.push(n);
        if digits.len() != seg.len() {
            break; // `3p1`: keep the 3, stop
        }
    }
    out
}

pub fn cmp_ver(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    std::cmp::Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data() -> ThreatData {
        ThreatData {
            cves: vec![
                CveRecord { id: "CVE-A".into(), product: "apache-httpd".into(), introduced: Some("2.4.49".into()), fixed: Some("2.4.50".into()), severity: Severity::High, summary: "s".into() },
                CveRecord { id: "CVE-B".into(), product: "apache-httpd".into(), introduced: Some("2.4.49".into()), fixed: Some("2.4.51".into()), severity: Severity::Critical, summary: "s".into() },
                CveRecord { id: "CVE-C".into(), product: "php".into(), introduced: None, fixed: Some("7.4.0".into()), severity: Severity::Medium, summary: "s".into() },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn version_parsing() {
        assert_eq!(parse_version("2.4.49"), vec![2, 4, 49]);
        assert_eq!(parse_version("v1.2"), vec![1, 2]);
        assert_eq!(parse_version("2.4.49-1ubuntu3"), vec![2, 4, 49]);
        assert_eq!(parse_version("7.4.3p1"), vec![7, 4, 3]);
        assert!(parse_version("latest").is_empty());
    }

    #[test]
    fn version_comparison_pads_with_zero() {
        assert!(cmp_ver(&[2, 4], &[2, 4, 0]).is_eq());
        assert!(cmp_ver(&[2, 4, 10], &[2, 4, 9]).is_gt());
        assert!(cmp_ver(&[1, 9], &[1, 10]).is_lt());
    }

    #[test]
    fn range_matching_is_introduced_inclusive_fixed_exclusive() {
        let d = data();
        let ids = |v: &str| -> Vec<&str> { d.matching("apache-httpd", v).iter().map(|c| c.id.as_str()).collect() };
        assert_eq!(ids("2.4.48"), Vec::<&str>::new());
        assert_eq!(ids("2.4.49"), vec!["CVE-A", "CVE-B"]);
        assert_eq!(ids("2.4.50"), vec!["CVE-B"]);
        assert_eq!(ids("2.4.51"), Vec::<&str>::new());
        assert_eq!(d.matching("php", "5.6.0").len(), 1);
        assert!(d.matching("php", "garbage").is_empty());
        assert!(d.matching("nginx", "1.0").is_empty());
    }

    #[test]
    fn seed_is_valid_and_loads_without_a_file() {
        let s = ThreatData::seed();
        assert!(!s.cves.is_empty());
        let missing = ThreatData::load(Path::new("/definitely/not/here.json")).unwrap();
        assert!(missing.lacks_exploit_data() && missing.cves.is_empty());
        // seeding does not duplicate
        let twice = ThreatData::seed().with_seed();
        assert_eq!(twice.cves.len(), s.cves.len());
    }

    #[test]
    fn kev_and_epss_lookups_are_case_insensitive() {
        let mut d = ThreatData::default();
        d.kev.insert("CVE-2021-41773".into(), KevInfo::default());
        d.epss.insert("CVE-2021-1".into(), 0.5);
        assert!(d.is_kev("cve-2021-41773"));
        assert_eq!(d.epss_for("cve-2021-1"), Some(0.5));
        assert!(!d.lacks_exploit_data());
    }
}
