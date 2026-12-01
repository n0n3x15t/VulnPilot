//! Optional `config.yaml` settings for the dependency audit. (Alert settings live in [`crate::alert`].)
//!
//! ```yaml
//! audit_paths:            # projects `vulnpilot-cli audit` checks when no --path is given
//!   - ~/code/marketing-site
//!   - ~/code/api
//! audit_check_outdated: true   # ask public registries what is newest (sends package NAMES only)
//! osv_cache_ttl_hours: 24
//! ```

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct AuditSettings {
    pub paths: Vec<PathBuf>,
    pub check_outdated: bool,
    pub cache_ttl_hours: u64,
}

#[derive(Deserialize, Default)]
struct Raw {
    #[serde(default)]
    audit_paths: Vec<String>,
    #[serde(default)]
    audit_check_outdated: Option<bool>,
    #[serde(default)]
    osv_cache_ttl_hours: Option<u64>,
}

fn expand(p: &str) -> PathBuf {
    match (p.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(p),
    }
}

impl AuditSettings {
    pub fn load(path: &Path) -> Result<AuditSettings> {
        let raw: Raw = match std::fs::read_to_string(path) {
            Ok(s) => serde_yaml::from_str(&s).with_context(|| format!("invalid config file {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Raw::default(),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        Ok(AuditSettings {
            paths: raw.audit_paths.iter().map(|p| expand(p)).collect(),
            check_outdated: raw.audit_check_outdated.unwrap_or(true),
            cache_ttl_hours: raw.osv_cache_ttl_hours.unwrap_or(24).max(1),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_when_the_file_is_missing_or_empty() {
        let s = AuditSettings::load(Path::new("/no/such/config.yaml")).unwrap();
        assert!(s.paths.is_empty() && s.check_outdated && s.cache_ttl_hours == 24);
    }

    #[test]
    fn parses_paths_and_expands_home() {
        let dir = std::env::temp_dir().join(format!("vp-conf-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.yaml");
        std::fs::write(&p, "audit_paths:\n  - ~/code/web\n  - /abs/api\naudit_check_outdated: false\nosv_cache_ttl_hours: 0\nslack_webhook: https://x\n").unwrap();
        let s = AuditSettings::load(&p).unwrap();
        assert_eq!(s.paths.len(), 2);
        assert_eq!(s.paths[1], PathBuf::from("/abs/api"));
        if std::env::var_os("HOME").is_some() {
            assert!(!s.paths[0].to_string_lossy().starts_with('~'));
        }
        assert!(!s.check_outdated);
        assert_eq!(s.cache_ttl_hours, 1, "a zero TTL would hammer the feeds: clamp to 1h");
        std::fs::write(&p, "audit_paths: not-a-list\n").unwrap();
        assert!(AuditSettings::load(&p).is_err());
    }
}
