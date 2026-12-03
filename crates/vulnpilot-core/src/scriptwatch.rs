//! Third-party script watch: remember the scripts each in-scope page loads, and on the next recon flag any
//! that are **new** or whose Subresource-Integrity status **changed**. A new third-party script appearing on a
//! page you did not change is the classic sign of a supply-chain ("Magecart") compromise of that third party.
//!
//! This is the one recon feature that keeps state between runs: a small JSON baseline in the config directory,
//! keyed by host. Everything here is still read-only over the network (it only compares what the `page` tool
//! already saw). The diff is pure and unit-tested; the load/save wrappers are the only I/O.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::model::{Evidence, Finding, Severity, Tier};
use crate::recon_extra::ScriptInfo;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScriptRef {
    pub src: String,
    pub third_party: bool,
    pub integrity: bool,
}

impl From<&ScriptInfo> for ScriptRef {
    fn from(s: &ScriptInfo) -> Self {
        ScriptRef { src: s.src.clone(), third_party: s.third_party, integrity: s.integrity }
    }
}

/// One difference since the last run, for display.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ScriptChange {
    Added { src: String, third_party: bool, integrity: bool },
    Removed { src: String },
    IntegrityLost { src: String },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Baseline {
    #[serde(default)]
    hosts: BTreeMap<String, Vec<ScriptRef>>,
}

impl Baseline {
    pub fn load(path: &Path) -> Baseline {
        std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(self).unwrap_or_default())
    }
    pub fn get(&self, host: &str) -> Option<&Vec<ScriptRef>> {
        self.hosts.get(host)
    }
    pub fn set(&mut self, host: &str, scripts: Vec<ScriptRef>) {
        self.hosts.insert(host.to_string(), scripts);
    }
    pub fn seen(&self, host: &str) -> bool {
        self.hosts.contains_key(host)
    }
}

/// Compare the previous and current script sets. The first time a host is seen there is no previous set, so
/// nothing is flagged (the baseline is just established). Pure.
pub fn diff(previous: Option<&[ScriptRef]>, current: &[ScriptRef]) -> Vec<ScriptChange> {
    let Some(prev) = previous else { return Vec::new() };
    let mut changes = Vec::new();
    for c in current {
        match prev.iter().find(|p| p.src == c.src) {
            None => changes.push(ScriptChange::Added { src: c.src.clone(), third_party: c.third_party, integrity: c.integrity }),
            Some(p) if p.integrity && !c.integrity => changes.push(ScriptChange::IntegrityLost { src: c.src.clone() }),
            Some(_) => {}
        }
    }
    for p in prev {
        if !current.iter().any(|c| c.src == p.src) {
            changes.push(ScriptChange::Removed { src: p.src.clone() });
        }
    }
    changes
}

/// Turn the changes into findings. A newly-appeared third-party script is the one that matters most.
pub fn findings(host: &str, changes: &[ScriptChange]) -> Vec<Finding> {
    changes
        .iter()
        .filter_map(|c| match c {
            ScriptChange::Added { src, third_party: true, integrity } => Some(Finding::new(
                "script-watch",
                "New third-party script appeared",
                if *integrity { Severity::Medium } else { Severity::High },
                Tier::Passive,
                host,
                "/",
                Evidence::new(format!("GET https://{host}"), format!("a third-party script not seen on the last recon is now loaded: {src}{}", if *integrity { " (has an integrity hash)" } else { " (no integrity hash)" }), Some(src)),
                "Confirm you added this script. A new third-party script you did not add is the classic sign of a supply-chain (Magecart) compromise. Pin it with Subresource Integrity and a strict CSP.",
            )),
            ScriptChange::IntegrityLost { src } => Some(Finding::new(
                "script-watch",
                "Script lost its integrity hash",
                Severity::Medium,
                Tier::Passive,
                host,
                "/",
                Evidence::new(format!("GET https://{host}"), format!("{src} was served with a Subresource-Integrity hash before and is not now"), Some(src)),
                "Restore the integrity attribute so the browser rejects a tampered script.",
            )),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(src: &str, third: bool, integ: bool) -> ScriptRef {
        ScriptRef { src: src.into(), third_party: third, integrity: integ }
    }

    #[test]
    fn first_run_flags_nothing() {
        assert!(diff(None, &[s("https://cdn.test/a.js", true, false)]).is_empty());
    }

    #[test]
    fn a_new_third_party_script_is_flagged_high_without_sri() {
        let prev = vec![s("/app.js", false, false)];
        let cur = vec![s("/app.js", false, false), s("https://evil.test/skim.js", true, false)];
        let changes = diff(Some(&prev), &cur);
        assert_eq!(changes.len(), 1);
        let f = findings("shop.example.com", &changes);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].evidence.request.contains("shop.example.com"));
    }

    #[test]
    fn lost_integrity_is_flagged_removed_is_not_a_finding() {
        let prev = vec![s("https://cdn.test/lib.js", true, true), s("https://old.test/x.js", true, true)];
        let cur = vec![s("https://cdn.test/lib.js", true, false)];
        let changes = diff(Some(&prev), &cur);
        assert!(changes.contains(&ScriptChange::IntegrityLost { src: "https://cdn.test/lib.js".into() }));
        assert!(changes.contains(&ScriptChange::Removed { src: "https://old.test/x.js".into() }));
        // removal is shown as a change but is not, by itself, a finding
        let f = findings("x", &changes);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].title, "Script lost its integrity hash");
    }

    #[test]
    fn baseline_roundtrips() {
        let dir = std::env::temp_dir().join(format!("vp-sw-{}", std::process::id()));
        let path = dir.join("script-baseline.json");
        let mut b = Baseline::default();
        b.set("a.example.com", vec![s("/x.js", false, false)]);
        b.save(&path).unwrap();
        let loaded = Baseline::load(&path);
        assert!(loaded.seen("a.example.com"));
        assert_eq!(loaded.get("a.example.com").unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
