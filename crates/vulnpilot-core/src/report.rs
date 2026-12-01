//! JSON scan report (HTML/Markdown arrive in Phase 1).

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::model::{Finding, Severity};
use crate::scanner::HostResult;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Skipped {
    pub host: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub mode: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub finished_at: OffsetDateTime,
    pub hosts: Vec<HostResult>,
    /// Hosts that were in scope but not scanned (e.g. ownership not verified).
    pub skipped: Vec<Skipped>,
    pub summary: BTreeMap<String, usize>,
    /// Set when scoring had to fall back (e.g. no KEV/EPSS data loaded).
    #[serde(default)]
    pub scoring_note: Option<String>,
}

impl ScanReport {
    pub fn new(
        mode: &str,
        started_at: OffsetDateTime,
        hosts: Vec<HostResult>,
        skipped: Vec<Skipped>,
    ) -> Self {
        let mut summary = BTreeMap::new();
        for sev in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info] {
            summary.insert(sev.label().to_lowercase(), 0usize);
        }
        for f in hosts.iter().flat_map(|h| &h.findings) {
            *summary.entry(f.severity.label().to_lowercase()).or_insert(0) += 1;
        }
        ScanReport {
            tool: "vulnpilot".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            mode: mode.into(),
            started_at,
            finished_at: OffsetDateTime::now_utc(),
            hosts,
            skipped,
            summary,
            scoring_note: None,
        }
    }

    pub fn with_scoring_note(mut self, note: Option<String>) -> Self {
        self.scoring_note = note;
        self
    }

    /// All findings in "fix first" order (KEV first, then score).
    pub fn ranked(&self) -> Vec<&Finding> {
        crate::scoring::rank(self.findings())
    }

    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.hosts.iter().flat_map(|h| h.findings.iter())
    }

    pub fn count(&self, sev: Severity) -> usize {
        self.findings().filter(|f| f.severity == sev).count()
    }

    /// Critical or High present, or anything exploited in the wild (the CLI exits non-zero on this).
    pub fn has_blocking(&self) -> bool {
        self.count(Severity::Critical) + self.count(Severity::High) > 0 || self.findings().any(|f| f.kev)
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn write_json(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, self.to_json()?)?;
        Ok(())
    }
}
