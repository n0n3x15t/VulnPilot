//! SQLite history, shared by the scheduled CLI runs and the desktop app (WAL mode, bundled SQLite).
//!
//! Tables: `scans`, `scan_hosts`, `findings`, `hosts`. Phase 3 adds `dependencies` and `kev_catalog`.
//! `first_seen` carries across scans by `check_id + host + endpoint` (see [`crate::diff`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::diff::{carry_first_seen, diff_host, Baseline, HostSnapshot, ScanDiff};
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::report::ScanReport;
use crate::scope::Scope;

const SCHEMA_VERSION: i32 = 2;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at   TEXT NOT NULL,
    finished_at  TEXT NOT NULL,
    mode         TEXT NOT NULL,
    host_count   INTEGER NOT NULL,
    scoring_note TEXT,
    report_json  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_hosts (
    scan_id          INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host             TEXT NOT NULL,
    reachable        INTEGER NOT NULL,
    checks_completed TEXT NOT NULL,
    error_count      INTEGER NOT NULL,
    PRIMARY KEY (scan_id, host)
);
CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    scan_host     TEXT NOT NULL,
    check_id      TEXT NOT NULL,
    host          TEXT NOT NULL,
    endpoint      TEXT NOT NULL,
    title         TEXT NOT NULL,
    tier          TEXT NOT NULL,
    severity      TEXT NOT NULL,
    score         REAL NOT NULL,
    kev           INTEGER NOT NULL DEFAULT 0,
    epss          REAL,
    cve           TEXT,
    evidence_json TEXT NOT NULL,
    remediation   TEXT NOT NULL,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_host_check ON findings(scan_host, check_id, scan_id);
CREATE TABLE IF NOT EXISTS kev_catalog (
    cve               TEXT PRIMARY KEY,
    vendor            TEXT,
    product           TEXT,
    name              TEXT,
    short_description TEXT,
    date_added        TEXT,
    due_date          TEXT,
    ransomware        INTEGER NOT NULL DEFAULT 0,
    required_action   TEXT,
    first_imported_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS epss (
    cve        TEXT PRIMARY KEY,
    score      REAL NOT NULL,
    percentile REAL,
    fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS osv_cache (
    ecosystem  TEXT NOT NULL,
    name       TEXT NOT NULL,
    version    TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    vulns_json TEXT NOT NULL,
    PRIMARY KEY (ecosystem, name, version)
);
CREATE TABLE IF NOT EXISTS latest_cache (
    ecosystem  TEXT NOT NULL,
    name       TEXT NOT NULL,
    latest     TEXT,
    fetched_at TEXT NOT NULL,
    PRIMARY KEY (ecosystem, name)
);
CREATE TABLE IF NOT EXISTS dependencies (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id          INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    project          TEXT NOT NULL,
    ecosystem        TEXT NOT NULL,
    name             TEXT NOT NULL,
    version          TEXT NOT NULL,
    exact            INTEGER NOT NULL,
    vulnerable_range TEXT,
    fixed_version    TEXT,
    advisory_ids     TEXT NOT NULL,
    severity         TEXT NOT NULL,
    kev              INTEGER NOT NULL DEFAULT 0,
    latest_version   TEXT,
    outdated         INTEGER NOT NULL DEFAULT 0,
    source_file      TEXT,
    first_seen       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deps_scan ON dependencies(scan_id);
CREATE TABLE IF NOT EXISTS kev_alerts (
    key        TEXT PRIMARY KEY,
    cve        TEXT NOT NULL,
    alerted_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
    host             TEXT PRIMARY KEY,
    exposure         TEXT,
    data_sensitivity TEXT,
    active_ok        INTEGER,
    last_scan_id     INTEGER,
    last_scan_at     TEXT,
    last_reachable   INTEGER
);
";

pub struct Store {
    pub(crate) conn: Connection,
}

pub struct SavedScan {
    pub id: i64,
    pub diff: ScanDiff,
}

#[derive(Debug, Clone)]
pub struct ScanSummary {
    pub id: i64,
    pub started_at: String,
    pub finished_at: String,
    pub mode: String,
    pub host_count: i64,
    /// Findings by severity label (`critical`, `high`, ...).
    pub counts: BTreeMap<String, usize>,
    /// Hosts that could not be reached in this scan (zero findings there means "unknown", not "clean").
    pub unreachable: usize,
}

/// A host the database knows about, with its last scan.
#[derive(Debug, Clone)]
pub struct HostRow {
    pub host: String,
    pub last_scan_id: Option<i64>,
    pub last_scan_at: Option<String>,
    pub last_reachable: bool,
}

fn rfc(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn parse_time(s: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(s, &Rfc3339).with_context(|| format!("bad timestamp in database: {s}"))
}

fn sev_str(s: Severity) -> String {
    serde_json::to_value(s).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()
}

fn sev_from(s: &str) -> Result<Severity> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).map_err(|_| anyhow!("bad severity in database: {s}"))
}

/// If `path` is an existing database whose schema is newer than this build understands, return that version.
/// Opened read-only so probing never creates or migrates anything; any error (missing, not a database) is `None`.
fn probe_newer_schema(path: &Path) -> Option<i32> {
    if !path.exists() {
        return None;
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).ok()?;
    let version: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).ok()?;
    (version > SCHEMA_VERSION).then_some(version)
}

/// Move an incompatible (newer-schema) database and its WAL/SHM sidecars aside to timestamped backups, so a
/// fresh one can be created in its place. The data is preserved on disk, never deleted.
fn move_incompatible_db_aside(path: &Path, newer: i32) -> Result<()> {
    let ts = OffsetDateTime::now_utc().unix_timestamp();
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("vulnpilot.db");
    let backup = path.with_file_name(format!("{name}.bak-schema{newer}-{ts}"));
    std::fs::rename(path, &backup).with_context(|| {
        format!(
            "database {} was written by a newer VulnPilot (schema {newer}, this build understands {SCHEMA_VERSION}); could not move it aside to {}",
            path.display(),
            backup.display()
        )
    })?;
    for ext in ["-wal", "-shm"] {
        let side = sidecar(path, ext);
        if side.exists() {
            let _ = std::fs::rename(&side, sidecar(&backup, ext));
        }
    }
    tracing::warn!(
        "database {} was written by a newer VulnPilot (schema {newer}); moved it to {} and started a fresh database",
        path.display(),
        backup.display()
    );
    Ok(())
}

/// `foo.db` + `-wal` -> `foo.db-wal` (SQLite's own sidecar naming).
fn sidecar(path: &Path, ext: &str) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(ext);
    std::path::PathBuf::from(s)
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Self-heal instead of dead-ending: a database written by a NEWER VulnPilot (a higher schema than
        // this build knows) can never be read here, so move it aside — kept as a timestamped backup, never
        // deleted — and start fresh. This DB is local history/cache; a re-scan rebuilds it. The hard guard in
        // `init` stays as defence in depth (and for in-memory databases).
        if let Some(newer) = probe_newer_schema(path) {
            move_incompatible_db_aside(path, newer)?;
        }
        let conn = Connection::open(path).with_context(|| format!("cannot open database {}", path.display()))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Store> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Store> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // WAL so the GUI can read while a scheduled scan writes. (A no-op for in-memory databases.)
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let version: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(anyhow!("database was written by a newer VulnPilot (schema {version}); refusing to touch it"));
        }
        if version < SCHEMA_VERSION {
            conn.execute_batch(SCHEMA)?;
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        Ok(Store { conn })
    }

    /// Persist a scan. In one transaction this: loads each host's per-check baseline, carries
    /// `first_seen` onto recurring findings (mutating `report`, so reports show true ages), computes
    /// the diff, and writes everything. Returns the new scan id and the diff.
    pub fn save_scan(&mut self, report: &mut ScanReport, scope: &Scope) -> Result<SavedScan> {
        self.save_scan_with(report, Some(scope))
    }

    /// Like [`Store::save_scan`] but the scope is optional: dependency audits have no scope hosts.
    pub fn save_scan_with(&mut self, report: &mut ScanReport, scope: Option<&Scope>) -> Result<SavedScan> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO scans (started_at, finished_at, mode, host_count, scoring_note, report_json) VALUES (?1, ?2, ?3, ?4, ?5, '')",
            params![rfc(report.started_at), rfc(report.finished_at), report.mode, report.hosts.len() as i64, report.scoring_note],
        )?;
        let scan_id = tx.last_insert_rowid();
        let finished = report.finished_at;

        let mut host_diffs = Vec::new();
        for hr in report.hosts.iter_mut() {
            let baseline = baseline_for(&tx, &hr.host, scan_id)?;
            if hr.reachable {
                carry_first_seen(&mut hr.findings, &baseline);
            }
            for f in hr.findings.iter_mut() {
                f.last_seen = finished;
            }
            let snap = HostSnapshot {
                host: hr.host.clone(),
                reachable: hr.reachable,
                checks_completed: hr.checks_completed.clone(),
                findings: hr.findings.clone(),
            };
            host_diffs.push(diff_host(&snap, &baseline));

            tx.execute(
                "INSERT INTO scan_hosts (scan_id, host, reachable, checks_completed, error_count) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![scan_id, hr.host, hr.reachable, serde_json::to_string(&hr.checks_completed)?, hr.errors.len() as i64],
            )?;
            for f in &hr.findings {
                insert_finding(&tx, scan_id, &hr.host, f)?;
            }
            let entry = scope.and_then(|s| s.find_host(&hr.host));
            // Projects scanned by `audit` (`deps:<name>`) are not scope hosts: keep them out of `hosts`.
            if entry.is_none() && hr.host.starts_with("deps:") {
                continue;
            }
            tx.execute(
                "INSERT INTO hosts (host, exposure, data_sensitivity, active_ok, last_scan_id, last_scan_at, last_reachable)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(host) DO UPDATE SET exposure=excluded.exposure, data_sensitivity=excluded.data_sensitivity,
                   active_ok=excluded.active_ok, last_scan_id=excluded.last_scan_id,
                   last_scan_at=excluded.last_scan_at, last_reachable=excluded.last_reachable",
                params![
                    hr.host,
                    entry.map(|e| format!("{:?}", e.exposure).to_lowercase()),
                    entry.map(|e| format!("{:?}", e.data_sensitivity).to_lowercase()),
                    entry.map(|e| e.active_ok),
                    scan_id,
                    rfc(finished),
                    hr.reachable
                ],
            )?;
        }

        // Written last, after the ages were carried over, so a re-rendered report matches.
        tx.execute("UPDATE scans SET report_json = ?1 WHERE id = ?2", params![report.to_json()?, scan_id])?;
        tx.commit()?;
        Ok(SavedScan { id: scan_id, diff: ScanDiff { scan_id, hosts: host_diffs } })
    }

    pub fn latest_scan_id(&self) -> Result<Option<i64>> {
        Ok(self.conn.query_row("SELECT MAX(id) FROM scans", [], |r| r.get::<_, Option<i64>>(0))?)
    }

    pub fn load_report(&self, scan_id: i64) -> Result<ScanReport> {
        let json: Option<String> = self
            .conn
            .query_row("SELECT report_json FROM scans WHERE id = ?1", [scan_id], |r| r.get(0))
            .optional()?;
        let json = json.ok_or_else(|| anyhow!("no scan with id {scan_id}"))?;
        serde_json::from_str(&json).context("stored report is corrupt")
    }

    /// Recompute the diff of a stored scan against the history that preceded it.
    pub fn diff_scan(&self, scan_id: i64) -> Result<ScanDiff> {
        let exists: Option<i64> = self.conn.query_row("SELECT id FROM scans WHERE id = ?1", [scan_id], |r| r.get(0)).optional()?;
        exists.ok_or_else(|| anyhow!("no scan with id {scan_id}"))?;

        let mut stmt = self
            .conn
            .prepare("SELECT host, reachable, checks_completed FROM scan_hosts WHERE scan_id = ?1 ORDER BY host")?;
        let rows: Vec<(String, bool, String)> =
            stmt.query_map([scan_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<std::result::Result<_, _>>()?;

        let mut hosts = Vec::new();
        for (host, reachable, completed) in rows {
            let snap = HostSnapshot {
                findings: load_findings(&self.conn, scan_id, &host, None)?,
                host: host.clone(),
                reachable,
                checks_completed: serde_json::from_str(&completed)?,
            };
            let baseline = baseline_for(&self.conn, &host, scan_id)?;
            hosts.push(diff_host(&snap, &baseline));
        }
        Ok(ScanDiff { scan_id, hosts })
    }

    pub fn list_scans(&self, limit: usize, host: Option<&str>) -> Result<Vec<ScanSummary>> {
        let sql = "SELECT id, started_at, finished_at, mode, host_count FROM scans
                   WHERE (?1 IS NULL OR id IN (SELECT scan_id FROM scan_hosts WHERE host = ?1))
                   ORDER BY id DESC LIMIT ?2";
        let mut stmt = self.conn.prepare(sql)?;
        let rows: Vec<ScanSummary> = stmt
            .query_map(params![host, limit as i64], |r| {
                Ok(ScanSummary {
                    id: r.get(0)?,
                    started_at: r.get(1)?,
                    finished_at: r.get(2)?,
                    mode: r.get(3)?,
                    host_count: r.get(4)?,
                    counts: BTreeMap::new(),
                    unreachable: 0,
                })
            })?
            .collect::<std::result::Result<_, _>>()?;

        let mut out = Vec::new();
        for mut s in rows {
            let mut st = self.conn.prepare("SELECT severity, COUNT(*) FROM findings WHERE scan_id = ?1 AND (?2 IS NULL OR scan_host = ?2) GROUP BY severity")?;
            for row in st.query_map(params![s.id, host], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
                let (sev, n) = row?;
                s.counts.insert(sev, n as usize);
            }
            s.unreachable = self.conn.query_row(
                "SELECT COUNT(*) FROM scan_hosts WHERE scan_id = ?1 AND reachable = 0 AND (?2 IS NULL OR host = ?2)",
                params![s.id, host],
                |r| r.get::<_, i64>(0),
            )? as usize;
            out.push(s);
        }
        Ok(out)
    }

    /// Every host or project the database has scanned (including `deps:<project>` audits).
    pub fn scanned_hosts(&self) -> Result<Vec<String>> {
        let mut st = self.conn.prepare("SELECT DISTINCT host FROM scan_hosts ORDER BY host")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?.collect::<std::result::Result<_, _>>()?;
        Ok(rows)
    }

    /// What is open RIGHT NOW: for every scanned host, each check's findings from the latest scan in which that
    /// check completed. (So an active finding does not vanish from the dashboard because a later scan was passive.)
    pub fn current_findings(&self) -> Result<Vec<Finding>> {
        let mut out = Vec::new();
        for host in self.scanned_hosts()? {
            for (_, findings) in baseline_for(&self.conn, &host, i64::MAX)? {
                out.extend(findings);
            }
        }
        Ok(out)
    }

    /// What is open on one host right now, by check.
    pub fn current_for_host(&self, host: &str) -> Result<crate::diff::Baseline> {
        baseline_for(&self.conn, host, i64::MAX)
    }

    /// Hosts the database knows about, with their last scan.
    pub fn hosts(&self) -> Result<Vec<HostRow>> {
        let mut st = self.conn.prepare("SELECT host, last_scan_id, last_scan_at, COALESCE(last_reachable, 0) FROM hosts ORDER BY host")?;
        let rows = st
            .query_map([], |r| {
                Ok(HostRow { host: r.get(0)?, last_scan_id: r.get(1)?, last_scan_at: r.get(2)?, last_reachable: r.get::<_, bool>(3)? })
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(rows)
    }
}

fn insert_finding(tx: &Transaction<'_>, scan_id: i64, scan_host: &str, f: &Finding) -> Result<()> {
    tx.execute(
        "INSERT INTO findings (scan_id, scan_host, check_id, host, endpoint, title, tier, severity, score, kev, epss, cve,
                               evidence_json, remediation, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            scan_id,
            scan_host,
            f.check_id,
            f.host,
            f.endpoint,
            f.title,
            if f.tier == Tier::Active { "active" } else { "passive" },
            sev_str(f.severity),
            f.score as f64,
            f.kev,
            f.epss.map(|e| e as f64),
            f.cve,
            serde_json::to_string(&f.evidence)?,
            f.remediation,
            rfc(f.first_seen),
            rfc(f.last_seen),
        ],
    )?;
    Ok(())
}

fn load_findings(conn: &Connection, scan_id: i64, scan_host: &str, check_id: Option<&str>) -> Result<Vec<Finding>> {
    let mut st = conn.prepare(
        "SELECT check_id, host, endpoint, title, tier, severity, score, kev, epss, cve, evidence_json, remediation, first_seen, last_seen
         FROM findings WHERE scan_id = ?1 AND scan_host = ?2 AND (?3 IS NULL OR check_id = ?3) ORDER BY id",
    )?;
    let rows = st.query_map(params![scan_id, scan_host, check_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, f64>(6)?,
            r.get::<_, bool>(7)?,
            r.get::<_, Option<f64>>(8)?,
            r.get::<_, Option<String>>(9)?,
            r.get::<_, String>(10)?,
            r.get::<_, String>(11)?,
            r.get::<_, String>(12)?,
            r.get::<_, String>(13)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (check_id, host, endpoint, title, tier, sev, score, kev, epss, cve, ev, remediation, first, last) = row?;
        let evidence: Evidence = serde_json::from_str(&ev).context("corrupt evidence in database")?;
        out.push(Finding {
            check_id,
            title,
            severity: sev_from(&sev)?,
            tier: if tier == "active" { Tier::Active } else { Tier::Passive },
            host,
            endpoint,
            evidence,
            remediation,
            cve,
            score: score as f32,
            kev,
            epss: epss.map(|e| e as f32),
            first_seen: parse_time(&first)?,
            last_seen: parse_time(&last)?,
        });
    }
    Ok(out)
}

/// For each check: the findings from the latest earlier scan where that check completed on `host`.
pub(crate) fn baseline_for(conn: &Connection, host: &str, before_scan_id: i64) -> Result<Baseline> {
    let mut st = conn.prepare("SELECT scan_id, checks_completed FROM scan_hosts WHERE host = ?1 AND reachable = 1 AND scan_id < ?2 ORDER BY scan_id DESC")?;
    let prior: Vec<(i64, String)> = st.query_map(params![host, before_scan_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<_, _>>()?;

    let mut baseline = Baseline::new();
    let mut resolved_checks: BTreeSet<String> = BTreeSet::new();
    for (sid, completed) in prior {
        let completed: Vec<String> = serde_json::from_str(&completed)?;
        for check in completed {
            if resolved_checks.insert(check.clone()) {
                // `Some(empty)` matters: it records "this check ran and found nothing", which is what
                // lets a later reappearance count as new instead of inheriting an ancient age.
                baseline.insert(check.clone(), load_findings(conn, sid, host, Some(&check))?);
            }
        }
    }
    Ok(baseline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::HostResult;

    fn scope() -> Scope {
        Scope::from_yaml_str("hosts:\n  - host: h.test\n    scheme: http\n").unwrap()
    }

    fn finding(check: &str, ep: &str, sev: Severity) -> Finding {
        let mut f = Finding::new(check, "title", sev, Tier::Passive, "h.test", ep, Evidence::new("GET http://h.test/", "note", Some("snippet")), "fix it");
        f.score = 5.0;
        f
    }

    fn host(findings: Vec<Finding>, completed: &[&str], reachable: bool) -> HostResult {
        HostResult {
            host: "h.test".into(),
            reachable,
            skipped_checks: vec![],
            errors: vec![],
            checks_completed: completed.iter().map(|s| s.to_string()).collect(),
            notes: vec![],
            manual_review: vec![],
            findings,
        }
    }

    fn report(h: HostResult) -> ScanReport {
        ScanReport::new("passive", OffsetDateTime::now_utc(), vec![h], vec![])
    }

    #[test]
    fn round_trips_a_scan_and_lists_history() {
        let mut s = Store::open_in_memory().unwrap();
        let mut r = report(host(vec![finding("a", "/x", Severity::High), finding("a", "/y", Severity::Low)], &["a"], true));
        let saved = s.save_scan(&mut r, &scope()).unwrap();
        assert_eq!(saved.id, 1);
        assert!(saved.diff.hosts[0].first_scan);

        let back = s.load_report(saved.id).unwrap();
        assert_eq!(back.findings().count(), 2);
        let scans = s.list_scans(10, None).unwrap();
        assert_eq!(scans.len(), 1);
        assert_eq!(scans[0].counts.get("high"), Some(&1));
        assert_eq!(s.list_scans(10, Some("h.test")).unwrap().len(), 1);
        assert_eq!(s.list_scans(10, Some("other")).unwrap().len(), 0);
        assert_eq!(s.hosts().unwrap()[0].host, "h.test");
        assert!(s.load_report(99).is_err());
    }

    #[test]
    fn findings_keep_their_age_and_diff_matches_the_stored_diff() {
        let mut s = Store::open_in_memory().unwrap();
        let mut r1 = report(host(vec![finding("a", "/x", Severity::Medium)], &["a"], true));
        r1.hosts[0].findings[0].first_seen = OffsetDateTime::UNIX_EPOCH; // pretend it is old
        s.save_scan(&mut r1, &scope()).unwrap();

        let mut r2 = report(host(vec![finding("a", "/x", Severity::Medium), finding("a", "/new", Severity::Low)], &["a"], true));
        let saved = s.save_scan(&mut r2, &scope()).unwrap();
        assert_eq!(saved.diff.new_findings().len(), 1);
        assert_eq!(saved.diff.still_open_findings().len(), 1);
        // the report that is about to be rendered shows the true age
        assert_eq!(r2.hosts[0].findings[0].first_seen, OffsetDateTime::UNIX_EPOCH);
        assert_ne!(r2.hosts[0].findings[1].first_seen, OffsetDateTime::UNIX_EPOCH);
        // and so does the stored copy
        assert_eq!(s.load_report(saved.id).unwrap().hosts[0].findings[0].first_seen, OffsetDateTime::UNIX_EPOCH);

        let again = s.diff_scan(saved.id).unwrap();
        assert_eq!(again.new_findings().len(), saved.diff.new_findings().len());
        assert_eq!(again.still_open_findings().len(), 1);
    }

    #[test]
    fn resolved_then_reappearing_is_new_with_a_fresh_age() {
        let mut s = Store::open_in_memory().unwrap();
        let mut r1 = report(host(vec![finding("a", "/x", Severity::High)], &["a"], true));
        r1.hosts[0].findings[0].first_seen = OffsetDateTime::UNIX_EPOCH;
        s.save_scan(&mut r1, &scope()).unwrap();

        let mut r2 = report(host(vec![], &["a"], true));
        let fixed = s.save_scan(&mut r2, &scope()).unwrap();
        assert_eq!(fixed.diff.resolved_findings().len(), 1);

        let mut r3 = report(host(vec![finding("a", "/x", Severity::High)], &["a"], true));
        let back = s.save_scan(&mut r3, &scope()).unwrap();
        assert_eq!(back.diff.new_findings().len(), 1, "a regression counts as new");
        assert_ne!(r3.hosts[0].findings[0].first_seen, OffsetDateTime::UNIX_EPOCH);
    }

    #[test]
    fn unreachable_scans_and_skipped_checks_neither_resolve_nor_erase_age() {
        let mut s = Store::open_in_memory().unwrap();
        let mut r1 = report(host(vec![finding("active-thing", "/x", Severity::High)], &["active-thing", "a"], true));
        r1.hosts[0].findings[0].first_seen = OffsetDateTime::UNIX_EPOCH;
        s.save_scan(&mut r1, &scope()).unwrap();

        // host down: nothing is assessed
        let mut r2 = report(host(vec![], &[], false));
        let down = s.save_scan(&mut r2, &scope()).unwrap();
        assert!(!down.diff.hosts[0].assessed);
        assert!(down.diff.resolved_findings().is_empty());

        // host up again, but the active check was skipped this time: not resolved, just unverified
        let mut r3 = report(host(vec![], &["a"], true));
        let passive = s.save_scan(&mut r3, &scope()).unwrap();
        assert!(passive.diff.resolved_findings().is_empty());
        assert_eq!(passive.diff.hosts[0].unverified.len(), 1);

        // active check runs again and still finds it: it keeps the ORIGINAL age across the gap
        let mut r4 = report(host(vec![finding("active-thing", "/x", Severity::High)], &["active-thing", "a"], true));
        let back = s.save_scan(&mut r4, &scope()).unwrap();
        assert!(back.diff.new_findings().is_empty(), "{:?}", back.diff.new_findings().len());
        assert_eq!(back.diff.still_open_findings().len(), 1);
        assert_eq!(r4.hosts[0].findings[0].first_seen, OffsetDateTime::UNIX_EPOCH);
    }

    #[test]
    fn kev_escalation_is_detected_across_scans() {
        let mut s = Store::open_in_memory().unwrap();
        let mut r1 = report(host(vec![finding("a", "/x", Severity::High)], &["a"], true));
        s.save_scan(&mut r1, &scope()).unwrap();
        let mut f = finding("a", "/x", Severity::High);
        f.kev = true;
        let mut r2 = report(host(vec![f], &["a"], true));
        let saved = s.save_scan(&mut r2, &scope()).unwrap();
        assert_eq!(saved.diff.escalations().len(), 1);
        assert!(saved.diff.escalations()[0].became_kev);
    }

    #[test]
    fn history_marks_scans_where_a_host_was_down() {
        let mut s = Store::open_in_memory().unwrap();
        let mut up = report(host(vec![finding("a", "/x", Severity::Low)], &["a"], true));
        s.save_scan(&mut up, &scope()).unwrap();
        let mut down = report(host(vec![], &[], false));
        s.save_scan(&mut down, &scope()).unwrap();
        let scans = s.list_scans(10, None).unwrap();
        assert_eq!((scans[0].unreachable, scans[1].unreachable), (1, 0));
        assert!(!s.hosts().unwrap()[0].last_reachable);
    }

    #[test]
    fn a_database_from_the_future_is_moved_aside_and_a_fresh_one_opens() {
        let dir = std::env::temp_dir().join(format!("vp-db-{}-{}", std::process::id(), rand::random::<u32>()));
        let path = dir.join("v.db");
        std::fs::create_dir_all(&dir).unwrap();
        {
            let c = Connection::open(&path).unwrap();
            c.pragma_update(None, "user_version", 99).unwrap();
            // a marker table so we can prove the original file was preserved, not reused
            c.execute_batch("CREATE TABLE from_the_future (x INTEGER)").unwrap();
        }
        // opens cleanly now (no dead-end), at this build's schema
        let s = Store::open(&path).unwrap();
        assert_eq!(s.conn.query_row::<i32, _, _>("PRAGMA user_version", [], |r| r.get(0)).unwrap(), SCHEMA_VERSION);
        // the fresh db does not carry the future table
        assert!(s.conn.query_row::<i32, _, _>("SELECT count(*) FROM sqlite_master WHERE name='from_the_future'", [], |r| r.get(0)).unwrap() == 0);
        // the original was preserved as a backup, not deleted
        let backups: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().contains("bak-schema99")).collect();
        assert_eq!(backups.len(), 1, "the incompatible database is kept as a backup");
        // and that backup still has the future marker
        let b = Connection::open(backups[0].path()).unwrap();
        assert_eq!(b.query_row::<i32, _, _>("SELECT count(*) FROM sqlite_master WHERE name='from_the_future'", [], |r| r.get(0)).unwrap(), 1);
    }

    #[test]
    fn the_hard_guard_still_rejects_a_future_in_memory_database() {
        // `init` keeps the dead-end guard as defence in depth (open() is what self-heals, using the path).
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "user_version", 99).unwrap();
        let err = Store::init(conn).err().expect("must refuse").to_string();
        assert!(err.contains("newer VulnPilot"), "{err}");
    }

    #[test]
    fn file_database_persists_between_opens() {
        let dir = std::env::temp_dir().join(format!("vp-db-{}-{}", std::process::id(), rand::random::<u32>()));
        let path = dir.join("v.db");
        {
            let mut s = Store::open(&path).unwrap();
            let mut r = report(host(vec![finding("a", "/x", Severity::Low)], &["a"], true));
            s.save_scan(&mut r, &scope()).unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert_eq!(s.latest_scan_id().unwrap(), Some(1));
        assert_eq!(s.load_report(1).unwrap().findings().count(), 1);
    }

    #[test]
    fn current_findings_keep_active_findings_across_a_passive_rescan_and_drop_fixed_ones() {
        let mut s = Store::open_in_memory().unwrap();
        // scan 1 (active): an active finding and a passive one
        let mut f_active = finding("api-auth-missing", "/api/x", Severity::High);
        f_active.tier = Tier::Active;
        let mut r1 = report(host(vec![f_active, finding("security-headers", "/", Severity::Low)], &["api-auth-missing", "security-headers"], true));
        s.save_scan(&mut r1, &scope()).unwrap();
        // scan 2 (passive): the active check did not run; the passive finding is gone (fixed)
        let mut r2 = report(host(vec![], &["security-headers"], true));
        s.save_scan(&mut r2, &scope()).unwrap();
        let now: Vec<String> = s.current_findings().unwrap().into_iter().map(|f| f.check_id).collect();
        assert_eq!(now, vec!["api-auth-missing".to_string()], "the active finding is still known; the fixed passive one is gone");
        assert_eq!(s.scanned_hosts().unwrap(), vec!["h.test".to_string()]);
    }
}
