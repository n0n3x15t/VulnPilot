//! Audit log: one line per request attempt (including blocked ones). Paths only, never query strings.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub struct AuditLog {
    file: Mutex<Option<File>>,
}

impl AuditLog {
    pub fn open(path: Option<&Path>) -> std::io::Result<AuditLog> {
        let file = match path {
            Some(p) => {
                if let Some(dir) = p.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                Some(OpenOptions::new().create(true).append(true).open(p)?)
            }
            None => None,
        };
        Ok(AuditLog { file: Mutex::new(file) })
    }

    /// `outcome` is a status code, `BLOCKED:<reason>` or `ERROR:<kind>`.
    pub fn record(&self, method: &str, host: &str, path: &str, check_id: &str, outcome: &str) {
        let ts = OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default();
        let line = format!(
            "{ts} {method} {} {} check={} -> {}\n",
            clean(host),
            clean(path),
            clean(check_id),
            clean(outcome)
        );
        if let Ok(mut guard) = self.file.lock() {
            if let Some(f) = guard.as_mut() {
                let _ = f.write_all(line.as_bytes());
            }
        }
    }
}

/// Keep each log entry on one line, whatever a server or check put in it.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() || c == ' ' { '_' } else { c }).collect()
}
