//! Recorded exchanges: redacted before they are kept, held in memory for the live view and in a small SQLite file
//! for the retention period.

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;
use std::sync::{LazyLock, Mutex};

use anyhow::Result;
use regex::Regex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use crate::model::Severity;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Issue {
    pub check: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub fix: String,
    /// About the whole site (e.g. a missing header on every page) rather than this one path.
    #[serde(default)]
    pub per_site: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub id: u64,
    pub at: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub status: u16,
    pub kind: String,
    pub duration_ms: u64,
    pub req_headers: Vec<(String, String)>,
    pub req_body: Option<String>,
    pub resp_headers: Vec<(String, String)>,
    pub resp_body: Option<String>,
    pub resp_size: u64,
    /// Body was not kept (too big, binary, or bodies skipped).
    pub body_note: Option<String>,
    pub issues: Vec<Issue>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntrySummary {
    pub id: u64,
    pub at: String,
    pub method: String,
    pub status: u16,
    pub host: String,
    /// `host[:port]` as written in a scope file.
    pub site: String,
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub duration_ms: u64,
    pub worst: Option<Severity>,
    pub issues: usize,
}

impl Entry {
    pub fn summary(&self) -> EntrySummary {
        EntrySummary {
            id: self.id,
            at: self.at.clone(),
            method: self.method.clone(),
            status: self.status,
            host: self.host.clone(),
            site: self.site(),
            path: self.path.clone(),
            kind: self.kind.clone(),
            size: self.resp_size,
            duration_ms: self.duration_ms,
            worst: self.issues.iter().map(|i| i.severity).min_by_key(|s| sev_rank(*s)),
            issues: self.issues.len(),
        }
    }
    /// `host[:port]` as written in a scope file.
    pub fn site(&self) -> String {
        let default = if self.scheme == "https" { 443 } else { 80 };
        if self.port == default { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }
}

pub fn sev_rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    }
}

// ---- redaction ---------------------------------------------------------------------------------------------------

const SENSITIVE_HEADERS: &[&str] = &["authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token", "x-amz-security-token"];

/// Header values that carry credentials are replaced; for Set-Cookie and Cookie the names (and cookie flags) are kept.
pub fn redact_header(name: &str, value: &str) -> String {
    let n = name.to_ascii_lowercase();
    if !SENSITIVE_HEADERS.contains(&n.as_str()) && !n.contains("token") && !n.contains("secret") && !n.contains("api-key") {
        return value.chars().take(2000).collect();
    }
    match n.as_str() {
        "cookie" => value.split(';').filter_map(|p| p.split('=').next()).map(|k| format!("{}=[redacted]", k.trim())).collect::<Vec<_>>().join("; "),
        "set-cookie" => {
            let mut parts = value.split(';');
            let name = parts.next().and_then(|nv| nv.split('=').next()).unwrap_or("").trim().to_string();
            let attrs: Vec<&str> = parts.map(str::trim).collect();
            if attrs.is_empty() { format!("{name}=[redacted]") } else { format!("{name}=[redacted]; {}", attrs.join("; ")) }
        }
        "authorization" | "proxy-authorization" => value.split_whitespace().next().map(|scheme| format!("{scheme} [redacted]")).unwrap_or_else(|| "[redacted]".into()),
        _ => "[redacted]".into(),
    }
}

static JSON_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)("[^"]*(?:pass|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|session|auth|cookie)[^"]*"\s*:\s*)"(?:[^"\\]|\\.)*""#).unwrap()
});
static FORM_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(^|&)([^=&]*(?:pass|pwd|secret|token|key|credential|session|auth|otp|code)[^=&]*)=([^&]*)").unwrap()
});

/// Redact a body for storage: credentials in JSON, form fields and `NAME=value` text become `[redacted]`.
pub fn redact_body(body: &str, content_type: &str) -> String {
    let ct = content_type.to_ascii_lowercase();
    let s = if ct.contains("x-www-form-urlencoded") {
        FORM_SECRET.replace_all(body, "$1$2=[redacted]").into_owned()
    } else {
        JSON_SECRET.replace_all(body, "$1\"[redacted]\"").into_owned()
    };
    crate::redact::redact_text(&s)
}

// ---- store -----------------------------------------------------------------------------------------------------------

pub const MAX_IN_MEMORY: usize = 5000;

#[derive(Default)]
struct Inner {
    entries: VecDeque<Entry>,
    next_id: u64,
    passed_through: u64,
    other_sites: BTreeSet<String>,
    not_covered: BTreeSet<String>,
    errors: u64,
}

/// Thread-safe capture store. `db` is optional (tests run in memory only).
pub struct TrafficStore {
    inner: Mutex<Inner>,
    db: Option<Mutex<Connection>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Counters {
    pub recorded: usize,
    pub passed_through: u64,
    pub other_sites: usize,
    pub not_covered: Vec<String>,
    pub errors: u64,
    pub issues: usize,
}

impl TrafficStore {
    pub fn in_memory() -> Self {
        TrafficStore { inner: Mutex::new(Inner { next_id: 1, ..Default::default() }), db: None }
    }

    /// Open (or create) the capture database and load what is still within `retention_days`.
    pub fn open(path: &Path, retention_days: i64) -> Result<Self> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY, at TEXT NOT NULL, json TEXT NOT NULL);")?;
        let cutoff = (time::OffsetDateTime::now_utc() - time::Duration::days(retention_days.max(0))).format(&time::format_description::well_known::Rfc3339)?;
        conn.execute("DELETE FROM entries WHERE at < ?1", params![cutoff])?;
        let mut inner = Inner { next_id: 1, ..Default::default() };
        {
            let mut st = conn.prepare("SELECT json FROM entries ORDER BY id DESC LIMIT ?1")?;
            let rows: Vec<String> = st.query_map(params![MAX_IN_MEMORY as i64], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
            for j in rows.into_iter().rev() {
                if let Ok(e) = serde_json::from_str::<Entry>(&j) {
                    inner.next_id = inner.next_id.max(e.id + 1);
                    inner.entries.push_back(e);
                }
            }
        }
        Ok(TrafficStore { inner: Mutex::new(inner), db: Some(Mutex::new(conn)) })
    }

    pub fn push(&self, mut e: Entry) -> u64 {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        e.id = g.next_id;
        g.next_id += 1;
        if let Some(db) = &self.db {
            if let (Ok(c), Ok(j)) = (db.lock(), serde_json::to_string(&e)) {
                let _ = c.execute("INSERT INTO entries (id, at, json) VALUES (?1, ?2, ?3)", params![e.id as i64, e.at, j]);
            }
        }
        let id = e.id;
        g.entries.push_back(e);
        while g.entries.len() > MAX_IN_MEMORY {
            g.entries.pop_front();
        }
        id
    }

    pub fn note_passthrough(&self, host: &str) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.passed_through += 1;
        if g.other_sites.len() < 10_000 {
            g.other_sites.insert(host.to_ascii_lowercase());
        }
    }

    pub fn note_not_covered(&self, host: &str) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.not_covered.insert(host.to_ascii_lowercase());
    }

    pub fn note_error(&self) {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).errors += 1;
    }

    /// Newest last. `after` returns only entries with a larger id (for polling).
    pub fn list(&self, after: u64, limit: usize) -> Vec<EntrySummary> {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let v: Vec<EntrySummary> = g.entries.iter().filter(|e| e.id > after).map(Entry::summary).collect();
        let n = v.len();
        v.into_iter().skip(n.saturating_sub(limit)).collect()
    }

    pub fn get(&self, id: u64) -> Option<Entry> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).entries.iter().find(|e| e.id == id).cloned()
    }

    pub fn all(&self) -> Vec<Entry> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).entries.iter().cloned().collect()
    }

    pub fn counters(&self) -> Counters {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Counters {
            recorded: g.entries.len(),
            passed_through: g.passed_through,
            other_sites: g.other_sites.len(),
            not_covered: g.not_covered.iter().cloned().collect(),
            errors: g.errors,
            issues: g.entries.iter().map(|e| e.issues.len()).sum(),
        }
    }

    pub fn clear(&self) -> Result<()> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let next = g.next_id;
        *g = Inner { next_id: next, ..Default::default() };
        if let Some(db) = &self.db {
            if let Ok(c) = db.lock() {
                c.execute("DELETE FROM entries", [])?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_in_headers_are_redacted_but_names_and_flags_kept() {
        assert_eq!(redact_header("Authorization", "Bearer abc.def.ghi"), "Bearer [redacted]");
        assert_eq!(redact_header("Cookie", "sid=SECRET; theme=dark"), "sid=[redacted]; theme=[redacted]");
        assert_eq!(redact_header("Set-Cookie", "sid=SECRET; Path=/; HttpOnly"), "sid=[redacted]; Path=/; HttpOnly");
        assert_eq!(redact_header("X-CSRF-Token", "abc"), "[redacted]");
        assert_eq!(redact_header("Content-Type", "text/html"), "text/html");
    }

    #[test]
    fn credentials_in_bodies_are_redacted() {
        let j = redact_body(r#"{"user":"ada","password":"hunter2","nested":{"api_key":"k-123"},"note":"ok"}"#, "application/json");
        assert!(!j.contains("hunter2") && !j.contains("k-123") && j.contains("\"user\":\"ada\"") && j.contains("\"note\":\"ok\""), "{j}");
        let f = redact_body("user=ada&password=hunter2&otp=123456&next=%2F", "application/x-www-form-urlencoded");
        assert!(!f.contains("hunter2") && !f.contains("123456") && f.contains("user=ada") && f.contains("next=%2F"), "{f}");
        let t = redact_body("DB_PASSWORD=s3cr3t\nurl=postgres://u:pw123@db/x", "text/plain");
        assert!(!t.contains("s3cr3t") && !t.contains("pw123"), "{t}");
    }

    fn entry(path: &str) -> Entry {
        Entry { id: 0, at: "2026-12-03T10:00:00Z".into(), method: "GET".into(), scheme: "https".into(), host: "a.test".into(), port: 443, path: path.into(), status: 200, kind: "html".into(), duration_ms: 5, req_headers: vec![], req_body: None, resp_headers: vec![], resp_body: None, resp_size: 0, body_note: None, issues: vec![] }
    }

    #[test]
    fn the_store_lists_incrementally_and_persists_within_retention() {
        let p = std::env::temp_dir().join(format!("vp-traffic-{}-{}.db", std::process::id(), rand::random::<u32>()));
        let s = TrafficStore::open(&p, 7).unwrap();
        let a = s.push(entry("/a"));
        let b = s.push(entry("/b"));
        assert!(b > a);
        assert_eq!(s.list(a, 10).len(), 1);
        s.note_passthrough("Google.com");
        s.note_passthrough("google.com");
        let c = s.counters();
        assert_eq!((c.recorded, c.passed_through, c.other_sites), (2, 2, 1));
        drop(s);
        let s2 = TrafficStore::open(&p, 7).unwrap();
        assert_eq!(s2.list(0, 10).len(), 2, "reloaded from disk");
        assert!(s2.push(entry("/c")) > b, "ids keep increasing");
        s2.clear().unwrap();
        assert!(TrafficStore::open(&p, 7).unwrap().list(0, 10).is_empty());
    }
}
