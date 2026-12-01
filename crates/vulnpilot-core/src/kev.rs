//! CISA Known Exploited Vulnerabilities (KEV) catalog: parsing and fetching.
//! Persistence, the diff against the stored catalog ("new entries") and the cross-match with what you
//! run live in [`crate::store`] (`sync_kev`, `kev_matches`).

use std::sync::LazyLock;

use anyhow::{anyhow, bail, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::feeds::FeedClient;
use crate::threat::KevInfo;

static CVE_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^CVE-\d{4}-\d{4,}$").unwrap());

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KevEntry {
    pub cve: String,
    pub vendor: String,
    pub product: String,
    pub name: String,
    pub short_description: String,
    pub date_added: Option<String>,
    pub due_date: Option<String>,
    pub ransomware: bool,
    pub required_action: String,
}

impl KevEntry {
    pub fn info(&self) -> KevInfo {
        KevInfo {
            vendor: Some(self.vendor.clone()),
            product: Some(self.product.clone()),
            date_added: self.date_added.clone(),
            due_date: self.due_date.clone(),
            required_action: Some(self.required_action.clone()),
            name: Some(self.name.clone()),
            ransomware: self.ransomware,
        }
    }
}

#[derive(Deserialize)]
struct RawCatalog {
    #[serde(default)]
    vulnerabilities: Vec<serde_json::Value>,
}

fn s(v: &serde_json::Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string()
}

fn opt(v: &serde_json::Value, k: &str) -> Option<String> {
    Some(s(v, k)).filter(|x| !x.is_empty())
}

/// Parse the CISA catalog JSON. Malformed entries are skipped; an empty or unparseable catalog is an
/// error (so a bad download can never look like "nothing is exploited").
pub fn parse_catalog(json: &str) -> Result<Vec<KevEntry>> {
    let raw: RawCatalog = serde_json::from_str(json).map_err(|e| anyhow!("not a KEV catalog: {e}"))?;
    if raw.vulnerabilities.is_empty() {
        bail!("the KEV catalog contains no entries (refusing to treat that as valid)");
    }
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for v in &raw.vulnerabilities {
        let cve = s(v, "cveID").to_ascii_uppercase();
        if !CVE_ID.is_match(&cve) || !seen.insert(cve.clone()) {
            continue;
        }
        out.push(KevEntry {
            cve,
            vendor: s(v, "vendorProject"),
            product: s(v, "product"),
            name: s(v, "vulnerabilityName"),
            short_description: s(v, "shortDescription"),
            date_added: opt(v, "dateAdded"),
            due_date: opt(v, "dueDate"),
            ransomware: s(v, "knownRansomwareCampaignUse").eq_ignore_ascii_case("known"),
            required_action: s(v, "requiredAction"),
        });
    }
    if out.is_empty() {
        bail!("the KEV catalog had no valid CVE entries");
    }
    Ok(out)
}

pub async fn fetch_catalog(feeds: &FeedClient) -> Result<Vec<KevEntry>> {
    let r = feeds.get(&feeds.config.kev.clone(), "kev").await?;
    if r.status != 200 {
        bail!("CISA KEV feed returned HTTP {}", r.status);
    }
    parse_catalog(&r.text())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "title":"CISA Catalog of Known Exploited Vulnerabilities","catalogVersion":"2026.11.30","count":4,
      "vulnerabilities":[
        {"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2","vulnerabilityName":"Log4Shell","dateAdded":"2021-12-10",
         "shortDescription":"JNDI.","requiredAction":"Apply updates.","dueDate":"2021-12-24","knownRansomwareCampaignUse":"Known","notes":"","cwes":["CWE-20"],"forensicTriage":"No"},
        {"cveID":"cve-2021-41773","vendorProject":"Apache","product":"HTTP Server","vulnerabilityName":"Path traversal","dateAdded":"2021-11-03",
         "shortDescription":"x","requiredAction":"Apply updates.","dueDate":"2021-11-17","knownRansomwareCampaignUse":"Unknown"},
        {"cveID":"not-a-cve","vendorProject":"x","product":"y"},
        {"cveID":"CVE-2021-44228","vendorProject":"dup","product":"dup"}
      ]}"#;

    #[test]
    fn parses_real_shape_normalizes_and_skips_junk() {
        let e = parse_catalog(SAMPLE).unwrap();
        assert_eq!(e.len(), 2, "invalid ids and duplicates are skipped: {e:#?}");
        assert_eq!(e[0].cve, "CVE-2021-44228");
        assert!(e[0].ransomware);
        assert_eq!(e[0].due_date.as_deref(), Some("2021-12-24"));
        assert_eq!(e[1].cve, "CVE-2021-41773", "lowercase ids are normalized");
        assert!(!e[1].ransomware);
        assert_eq!(e[1].info().vendor.as_deref(), Some("Apache"));
    }

    #[test]
    fn empty_or_garbage_catalogs_are_errors_not_empty_sets() {
        assert!(parse_catalog(r#"{"vulnerabilities":[]}"#).is_err());
        assert!(parse_catalog("<html>captive portal</html>").is_err());
        assert!(parse_catalog(r#"{"vulnerabilities":[{"cveID":"junk"}]}"#).is_err());
        assert!(parse_catalog("{}").is_err());
    }

    #[test]
    fn missing_optional_fields_are_tolerated() {
        let e = parse_catalog(r#"{"vulnerabilities":[{"cveID":"CVE-2020-0001"}]}"#).unwrap();
        assert_eq!(e[0].date_added, None);
        assert_eq!(e[0].due_date, None);
        assert!(!e[0].ransomware);
    }
}
