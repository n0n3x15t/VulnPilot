//! Core data model shared by every check, the scanner, reports and (later) storage.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::redact;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
            Severity::Critical => "Critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Passive,
    Active,
}

const MAX_SNIPPET: usize = 240;
const MAX_NOTE: usize = 600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    /// Method + URL of the request that produced the evidence.
    pub request: String,
    /// What diverged / what was found.
    pub note: String,
    /// Short, redacted excerpt of the response.
    pub snippet: Option<String>,
}

impl Evidence {
    /// The only way to build evidence. Snippets are redacted and truncated here, so a check
    /// cannot accidentally leak a secret it found.
    pub fn new(request: impl Into<String>, note: impl Into<String>, snippet: Option<&str>) -> Self {
        Evidence {
            request: request.into(),
            note: truncate(&note.into(), MAX_NOTE),
            snippet: snippet.map(|s| truncate(&redact::redact_text(s), MAX_SNIPPET)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub check_id: String,
    pub title: String,
    pub severity: Severity,
    pub tier: Tier,
    pub host: String,
    pub endpoint: String,
    pub evidence: Evidence,
    pub remediation: String,
    pub cve: Option<String>,
    /// Filled by the scoring engine. 0.0 until scored.
    pub score: f32,
    /// The finding's CVE is in the CISA KEV catalog: exploited in the wild, fix ASAP.
    #[serde(default)]
    pub kev: bool,
    /// EPSS probability (0..1) when known.
    #[serde(default)]
    pub epss: Option<f32>,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: OffsetDateTime,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        check_id: &str,
        title: impl Into<String>,
        severity: Severity,
        tier: Tier,
        host: &str,
        endpoint: impl Into<String>,
        evidence: Evidence,
        remediation: impl Into<String>,
    ) -> Self {
        let now = OffsetDateTime::now_utc();
        Finding {
            check_id: check_id.to_string(),
            title: title.into(),
            severity,
            tier,
            host: host.to_string(),
            endpoint: endpoint.into(),
            evidence,
            remediation: remediation.into(),
            cve: None,
            score: 0.0,
            kev: false,
            epss: None,
            first_seen: now,
            last_seen: now,
        }
    }

    /// Human-readable place: `example.com/.env` for a URL path, `deps:web npm:lodash@4.17.15 [GHSA-..]` otherwise.
    pub fn location(&self) -> String {
        if self.endpoint.starts_with('/') || self.endpoint.starts_with('?') {
            format!("{}{}", self.host, self.endpoint)
        } else {
            format!("{} {}", self.host, self.endpoint)
        }
    }

    /// Identity used to carry `first_seen` across scans (check + host + endpoint).
    pub fn key(&self) -> String {
        format!("{}|{}|{}", self.check_id, self.host, self.endpoint)
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_orders_critical_highest() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Low > Severity::Info);
    }

    #[test]
    fn evidence_redacts_and_truncates_snippets() {
        let e = Evidence::new("GET http://x/.env", "n", Some("DB_PASSWORD=hunter2hunter2"));
        let s = e.snippet.unwrap();
        assert!(!s.contains("hunter2"), "{s}");
        assert!(s.contains("len 14"), "{s}");

        let long = "a".repeat(1000);
        let e = Evidence::new("r", "n", Some(&long));
        assert!(e.snippet.unwrap().chars().count() <= MAX_SNIPPET + 1);
    }

    #[test]
    fn location_joins_paths_directly_and_other_endpoints_with_a_space() {
        let ev = Evidence::new("r", "n", None);
        let a = Finding::new("c", "t", Severity::Low, Tier::Passive, "example.com", "/.env", ev.clone(), "r");
        let b = Finding::new("c", "t", Severity::Low, Tier::Passive, "deps:web", "npm:lodash@4.17.15 [GHSA-x]", ev, "r");
        assert_eq!(a.location(), "example.com/.env");
        assert_eq!(b.location(), "deps:web npm:lodash@4.17.15 [GHSA-x]");
    }

    #[test]
    fn finding_key_ignores_title_and_time() {
        let ev = Evidence::new("r", "n", None);
        let a = Finding::new("c", "t1", Severity::Low, Tier::Passive, "h", "/p", ev.clone(), "r");
        let b = Finding::new("c", "t2", Severity::High, Tier::Passive, "h", "/p", ev, "r");
        assert_eq!(a.key(), b.key());
    }
}
