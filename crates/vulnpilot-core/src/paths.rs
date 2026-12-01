//! Where VulnPilot keeps its local config and logs. `VULNPILOT_HOME` overrides everything.

use std::path::PathBuf;

fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

/// Config dir (ownership tokens, later the DB).
pub fn config_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("VULNPILOT_HOME") {
        return PathBuf::from(p);
    }
    home().join(".config").join("vulnpilot")
}

/// Default audit log location (`~/Library/Logs/vulnpilot` on macOS).
pub fn audit_log_path() -> PathBuf {
    if let Some(p) = std::env::var_os("VULNPILOT_HOME") {
        return PathBuf::from(p).join("logs").join("audit.log");
    }
    if cfg!(target_os = "macos") {
        home().join("Library").join("Logs").join("vulnpilot").join("audit.log")
    } else {
        home().join(".local").join("state").join("vulnpilot").join("audit.log")
    }
}

/// Shared SQLite database (scheduled CLI runs and the desktop app read and write the same file).
pub fn db_path() -> PathBuf {
    config_dir().join("vulnpilot.db")
}

/// Optional settings file (alerts). Keep it private: it may hold a webhook URL.
pub fn config_file() -> PathBuf {
    config_dir().join("config.yaml")
}

/// Where scheduled scans write their reports.
pub fn reports_dir() -> PathBuf {
    config_dir().join("reports")
}

/// launchd agent logs (`~/Library/Logs/vulnpilot` on macOS).
pub fn log_dir() -> PathBuf {
    audit_log_path().parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."))
}
