//! Store methods for the Phase 3 tables: KEV catalog, EPSS, OSV and registry caches, dependency rows and
//! KEV alert de-duplication.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::epss::EpssScore;
use crate::kev::KevEntry;
use crate::model::Severity;
use crate::store::Store;
use crate::threat::{KevInfo, ThreatData};

fn rfc(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn age_secs(fetched_at: &str, now: OffsetDateTime) -> i64 {
    OffsetDateTime::parse(fetched_at, &Rfc3339).map(|t| (now - t).whole_seconds()).unwrap_or(i64::MAX)
}

#[derive(Debug, Clone)]
pub struct KevSync {
    pub total: usize,
    /// Entries first seen in THIS sync. Empty on the initial import (everything would be "new").
    pub new_entries: Vec<KevEntry>,
    pub initial_import: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepRow {
    pub project: String,
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub exact: bool,
    pub vulnerable_range: Option<String>,
    pub fixed_version: Option<String>,
    pub advisory_ids: Vec<String>,
    pub severity: Severity,
    pub kev: bool,
    pub latest_version: Option<String>,
    pub outdated: bool,
    pub source_file: String,
    pub first_seen: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MatchKind {
    Host,
    Package,
}

/// A CVE on the KEV list that affects something you run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KevMatch {
    pub cve: String,
    pub kind: MatchKind,
    /// What is affected, e.g. `npm lodash 4.17.15` or the finding title.
    pub subject: String,
    /// Where: a host + endpoint, or a project.
    pub location: String,
    pub fixed_version: Option<String>,
    pub info: KevInfo,
    pub epss: Option<f32>,
    /// Stable id used so the same match is alerted once.
    pub key: String,
}

impl Store {
    // ---- KEV ----------------------------------------------------------------------------------------

    /// Upsert the catalog and report which entries are new. `first_imported_at` is only set on insert,
    /// so it is the reliable "when did we first learn of this" marker (CISA's `dateAdded` is a date).
    pub fn sync_kev(&mut self, entries: &[KevEntry], now: OffsetDateTime) -> Result<KevSync> {
        let tx = self.conn.transaction()?;
        let before: i64 = tx.query_row("SELECT COUNT(*) FROM kev_catalog", [], |r| r.get(0))?;
        let mut new_entries = Vec::new();
        for e in entries {
            let exists: Option<String> = tx.query_row("SELECT cve FROM kev_catalog WHERE cve = ?1", [&e.cve], |r| r.get(0)).optional()?;
            if exists.is_none() {
                new_entries.push(e.clone());
            }
            tx.execute(
                "INSERT INTO kev_catalog (cve, vendor, product, name, short_description, date_added, due_date, ransomware, required_action, first_imported_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(cve) DO UPDATE SET vendor=excluded.vendor, product=excluded.product, name=excluded.name,
                   short_description=excluded.short_description, date_added=excluded.date_added, due_date=excluded.due_date,
                   ransomware=excluded.ransomware, required_action=excluded.required_action",
                params![e.cve, e.vendor, e.product, e.name, e.short_description, e.date_added, e.due_date, e.ransomware, e.required_action, rfc(now)],
            )?;
        }
        let total: i64 = tx.query_row("SELECT COUNT(*) FROM kev_catalog", [], |r| r.get(0))?;
        tx.commit()?;
        let initial_import = before == 0;
        Ok(KevSync { total: total as usize, new_entries: if initial_import { vec![] } else { new_entries }, initial_import })
    }

    pub fn kev_count(&self) -> Result<usize> {
        Ok(self.conn.query_row("SELECT COUNT(*) FROM kev_catalog", [], |r| r.get::<_, i64>(0))? as usize)
    }

    /// Newest first (by CISA's date added, then by when we imported it).
    pub fn kev_entries(&self, limit: usize) -> Result<Vec<KevEntry>> {
        let mut st = self.conn.prepare(
            "SELECT cve, vendor, product, name, short_description, date_added, due_date, ransomware, required_action
             FROM kev_catalog ORDER BY COALESCE(date_added,'') DESC, first_imported_at DESC, cve DESC LIMIT ?1",
        )?;
        let rows = st
            .query_map([limit as i64], |r| {
                Ok(KevEntry {
                    cve: r.get(0)?,
                    vendor: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    product: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    name: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    short_description: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    date_added: r.get(5)?,
                    due_date: r.get(6)?,
                    ransomware: r.get(7)?,
                    required_action: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
                })
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(rows)
    }

    pub fn kev_info_map(&self) -> Result<BTreeMap<String, KevInfo>> {
        Ok(self.kev_entries(usize::MAX >> 1)?.into_iter().map(|e| (e.cve.clone(), e.info())).collect())
    }

    // ---- EPSS ---------------------------------------------------------------------------------------

    pub fn upsert_epss(&mut self, scores: &[EpssScore], now: OffsetDateTime) -> Result<()> {
        let tx = self.conn.transaction()?;
        for s in scores {
            tx.execute(
                "INSERT INTO epss (cve, score, percentile, fetched_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(cve) DO UPDATE SET score=excluded.score, percentile=excluded.percentile, fetched_at=excluded.fetched_at",
                params![s.cve, s.score as f64, s.percentile as f64, rfc(now)],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn epss_map(&self) -> Result<BTreeMap<String, f32>> {
        let mut st = self.conn.prepare("SELECT cve, score FROM epss")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)? as f32)))?.collect::<std::result::Result<_, _>>()?;
        Ok(rows)
    }

    /// KEV + EPSS as loaded by `sync`, ready to layer over the optional JSON file.
    pub fn threat_data(&self) -> Result<ThreatData> {
        Ok(ThreatData { kev: self.kev_info_map()?, epss: self.epss_map()?, cves: vec![] })
    }

    /// Every CVE we hold a finding or dependency advisory for: the only ones worth asking EPSS about.
    pub fn known_cves(&self) -> Result<Vec<String>> {
        let mut set: BTreeSet<String> = BTreeSet::new();
        let mut st = self.conn.prepare("SELECT DISTINCT cve FROM findings WHERE cve IS NOT NULL")?;
        for r in st.query_map([], |r| r.get::<_, String>(0))? {
            set.insert(r?.to_ascii_uppercase());
        }
        let mut st = self.conn.prepare("SELECT advisory_ids FROM dependencies")?;
        for r in st.query_map([], |r| r.get::<_, String>(0))? {
            for id in serde_json::from_str::<Vec<String>>(&r?).unwrap_or_default() {
                if id.to_ascii_uppercase().starts_with("CVE-") {
                    set.insert(id.to_ascii_uppercase());
                }
            }
        }
        Ok(set.into_iter().collect())
    }

    // ---- OSV and registry caches -----------------------------------------------------------------

    /// `(json, age_seconds)` for a cached OSV answer (the full vulnerability records, `[]` if clean).
    pub fn osv_cached(&self, eco: &str, name: &str, version: &str, now: OffsetDateTime) -> Result<Option<(String, i64)>> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT vulns_json, fetched_at FROM osv_cache WHERE ecosystem=?1 AND name=?2 AND version=?3",
                params![eco, name, version],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(j, f)| (j, age_secs(&f, now))))
    }

    pub fn osv_put(&mut self, eco: &str, name: &str, version: &str, vulns_json: &str, now: OffsetDateTime) -> Result<()> {
        self.conn.execute(
            "INSERT INTO osv_cache (ecosystem, name, version, fetched_at, vulns_json) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(ecosystem, name, version) DO UPDATE SET fetched_at=excluded.fetched_at, vulns_json=excluded.vulns_json",
            params![eco, name, version, rfc(now), vulns_json],
        )?;
        Ok(())
    }

    pub fn osv_cached_keys(&self) -> Result<Vec<(String, String, String)>> {
        let mut st = self.conn.prepare("SELECT ecosystem, name, version FROM osv_cache ORDER BY ecosystem, name, version")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<std::result::Result<_, _>>()?;
        Ok(rows)
    }

    /// `Some((latest, age))`; `latest` is `None` when the registry does not know the package (private/unpublished).
    pub fn latest_cached(&self, eco: &str, name: &str, now: OffsetDateTime) -> Result<Option<(Option<String>, i64)>> {
        let row: Option<(Option<String>, String)> = self
            .conn
            .query_row("SELECT latest, fetched_at FROM latest_cache WHERE ecosystem=?1 AND name=?2", params![eco, name], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        Ok(row.map(|(l, f)| (l, age_secs(&f, now))))
    }

    pub fn latest_put(&mut self, eco: &str, name: &str, latest: Option<&str>, now: OffsetDateTime) -> Result<()> {
        self.conn.execute(
            "INSERT INTO latest_cache (ecosystem, name, latest, fetched_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(ecosystem, name) DO UPDATE SET latest=excluded.latest, fetched_at=excluded.fetched_at",
            params![eco, name, latest, rfc(now)],
        )?;
        Ok(())
    }

    // ---- dependencies -------------------------------------------------------------------------------

    pub fn save_dependencies(&mut self, scan_id: i64, rows: &[DepRow]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for r in rows {
            tx.execute(
                "INSERT INTO dependencies (scan_id, project, ecosystem, name, version, exact, vulnerable_range, fixed_version, advisory_ids,
                                           severity, kev, latest_version, outdated, source_file, first_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    scan_id,
                    r.project,
                    r.ecosystem,
                    r.name,
                    r.version,
                    r.exact,
                    r.vulnerable_range,
                    r.fixed_version,
                    serde_json::to_string(&r.advisory_ids)?,
                    serde_json::to_value(r.severity)?.as_str().unwrap_or("info"),
                    r.kev,
                    r.latest_version,
                    r.outdated,
                    r.source_file,
                    rfc(r.first_seen)
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The most recent audit's rows, per project (what the Packages screen shows).
    ///
    /// "Most recent" comes from the SCANS, not from the `dependencies` table: an audit that found nothing
    /// leaves no rows, and must still count as the latest answer (otherwise an old audit's findings would
    /// live on after you fixed them). Only audits whose vulnerability check ran to completion count, so a
    /// half-failed run does not hide what an earlier complete run knew.
    pub fn latest_dependencies(&self, project: Option<&str>) -> Result<Vec<DepRow>> {
        let mut st = self.conn.prepare(
            "SELECT d.project, d.ecosystem, d.name, d.version, d.exact, d.vulnerable_range, d.fixed_version, d.advisory_ids, d.severity, d.kev,
                    d.latest_version, d.outdated, d.source_file, d.first_seen
             FROM dependencies d
             WHERE d.scan_id = (SELECT MAX(sh.scan_id) FROM scan_hosts sh
                                WHERE sh.host = 'deps:' || d.project AND sh.reachable = 1
                                  AND sh.checks_completed LIKE '%\"dependency-vuln\"%')
               AND (?1 IS NULL OR d.project = ?1)
             ORDER BY d.project, d.kev DESC, d.severity DESC, d.name",
        )?;
        let rows: Vec<_> = st
            .query_map([project], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, bool>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, bool>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, bool>(11)?,
                    r.get::<_, Option<String>>(12)?,
                    r.get::<_, String>(13)?,
                ))
            })?
            .collect::<std::result::Result<_, _>>()?;
        let mut out = Vec::new();
        for (project, ecosystem, name, version, exact, range, fixed, adv, sev, kev, latest, outdated, source, first) in rows {
            out.push(DepRow {
                project,
                ecosystem,
                name,
                version,
                exact,
                vulnerable_range: range,
                fixed_version: fixed,
                advisory_ids: serde_json::from_str(&adv)?,
                severity: serde_json::from_value(serde_json::Value::String(sev)).unwrap_or(Severity::Info),
                kev,
                latest_version: latest,
                outdated,
                source_file: source.unwrap_or_default(),
                first_seen: OffsetDateTime::parse(&first, &Rfc3339)?,
            });
        }
        Ok(out)
    }

    // ---- KEV cross-match ---------------------------------------------------------------------------

    /// KEV CVEs that affect something you run, judged against the CURRENT catalog (so a CVE that was added
    /// to KEV after your last scan still matches). Sources: the latest software-fingerprint style findings
    /// that carry a CVE, and the latest dependency audit per project (all advisory aliases).
    pub fn kev_matches(&self) -> Result<Vec<KevMatch>> {
        let kev = self.kev_info_map()?;
        let epss = self.epss_map()?;
        let mut out: Vec<KevMatch> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();

        // Hosts: findings of each host's latest reachable scan that name a CVE.
        let mut st = self.conn.prepare(
            "SELECT f.cve, f.title, f.host, f.endpoint FROM findings f
             WHERE f.cve IS NOT NULL AND f.scan_host NOT LIKE 'deps:%'
               AND f.scan_id = (SELECT MAX(sh.scan_id) FROM scan_hosts sh WHERE sh.host = f.scan_host AND sh.reachable = 1)",
        )?;
        for r in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)))? {
            let (cve, title, host, endpoint) = r?;
            let cve = cve.to_ascii_uppercase();
            let Some(info) = kev.get(&cve) else { continue };
            let key = format!("host|{cve}|{host}{endpoint}");
            if seen.insert(key.clone()) {
                out.push(KevMatch { epss: epss.get(&cve).copied(), cve, kind: MatchKind::Host, subject: title, location: format!("{host}{endpoint}"), fixed_version: None, info: info.clone(), key });
            }
        }

        // Packages: every CVE alias of every vulnerable package in each project's latest audit.
        for d in self.latest_dependencies(None)? {
            for id in d.advisory_ids.iter().filter(|i| i.to_ascii_uppercase().starts_with("CVE-")) {
                let cve = id.to_ascii_uppercase();
                let Some(info) = kev.get(&cve) else { continue };
                let key = format!("pkg|{cve}|{}|{}:{}@{}", d.project, d.ecosystem, d.name, d.version);
                if seen.insert(key.clone()) {
                    out.push(KevMatch {
                        epss: epss.get(&cve).copied(),
                        cve,
                        kind: MatchKind::Package,
                        subject: format!("{} {} {}", d.ecosystem, d.name, d.version),
                        location: format!("project {}", d.project),
                        fixed_version: d.fixed_version.clone(),
                        info: info.clone(),
                        key,
                    });
                }
            }
        }
        out.sort_by(|a, b| a.info.due_date.cmp(&b.info.due_date).then(a.cve.cmp(&b.cve)));
        Ok(out)
    }

    /// Keys already alerted. Also forgets keys that no longer match, so a regression alerts again.
    pub fn kev_alerted_keys(&mut self, still_matching: &BTreeSet<String>) -> Result<BTreeSet<String>> {
        let tx = self.conn.transaction()?;
        let mut all: Vec<String> = Vec::new();
        {
            let mut st = tx.prepare("SELECT key FROM kev_alerts")?;
            for r in st.query_map([], |r| r.get::<_, String>(0))? {
                all.push(r?);
            }
        }
        let mut keep = BTreeSet::new();
        for k in all {
            if still_matching.contains(&k) {
                keep.insert(k);
            } else {
                tx.execute("DELETE FROM kev_alerts WHERE key = ?1", [&k])?;
            }
        }
        tx.commit()?;
        Ok(keep)
    }

    /// Record `(key, cve)` pairs as alerted (used when a scan/audit alert already announced them).
    pub fn mark_kev_keys(&mut self, keys: &[(String, String)], now: OffsetDateTime) -> Result<()> {
        let tx = self.conn.transaction()?;
        for (k, cve) in keys {
            tx.execute("INSERT OR IGNORE INTO kev_alerts (key, cve, alerted_at) VALUES (?1, ?2, ?3)", params![k, cve, rfc(now)])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn mark_kev_alerted(&mut self, matches: &[&KevMatch], now: OffsetDateTime) -> Result<()> {
        let tx = self.conn.transaction()?;
        for m in matches {
            tx.execute("INSERT OR IGNORE INTO kev_alerts (key, cve, alerted_at) VALUES (?1, ?2, ?3)", params![m.key, m.cve, rfc(now)])?;
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(cve: &str, added: &str) -> KevEntry {
        KevEntry {
            cve: cve.into(),
            vendor: "V".into(),
            product: "P".into(),
            name: format!("{cve} name"),
            short_description: "d".into(),
            date_added: Some(added.into()),
            due_date: Some("2026-12-31".into()),
            ransomware: false,
            required_action: "Apply updates.".into(),
        }
    }

    #[test]
    fn first_sync_is_an_initial_import_not_a_flood_of_events() {
        let mut s = Store::open_in_memory().unwrap();
        let now = OffsetDateTime::now_utc();
        let r = s.sync_kev(&[entry("CVE-2020-0001", "2020-01-01"), entry("CVE-2020-0002", "2020-01-02")], now).unwrap();
        assert!(r.initial_import && r.new_entries.is_empty());
        assert_eq!(r.total, 2);
    }

    #[test]
    fn later_syncs_report_only_genuinely_new_entries_and_keep_first_imported() {
        let mut s = Store::open_in_memory().unwrap();
        let t0 = OffsetDateTime::UNIX_EPOCH;
        s.sync_kev(&[entry("CVE-2020-0001", "2020-01-01")], t0).unwrap();

        let t1 = t0 + time::Duration::days(1);
        let r = s.sync_kev(&[entry("CVE-2020-0001", "2020-01-01"), entry("CVE-2020-0002", "2020-06-01")], t1).unwrap();
        assert!(!r.initial_import);
        assert_eq!(r.new_entries.iter().map(|e| e.cve.as_str()).collect::<Vec<_>>(), vec!["CVE-2020-0002"]);
        assert_eq!(r.total, 2);

        // a third sync with no change: nothing new, and first_imported_at of the old entry is untouched
        let r = s.sync_kev(&[entry("CVE-2020-0001", "2020-01-01"), entry("CVE-2020-0002", "2020-06-01")], t1).unwrap();
        assert!(r.new_entries.is_empty());
        let first: String = s.conn.query_row("SELECT first_imported_at FROM kev_catalog WHERE cve='CVE-2020-0001'", [], |r| r.get(0)).unwrap();
        assert!(first.starts_with("1970-01-01"), "{first}");
    }

    #[test]
    fn entries_update_in_place_and_list_newest_first() {
        let mut s = Store::open_in_memory().unwrap();
        let now = OffsetDateTime::now_utc();
        s.sync_kev(&[entry("CVE-2020-0001", "2020-01-01"), entry("CVE-2021-0009", "2021-05-05")], now).unwrap();
        let mut changed = entry("CVE-2020-0001", "2020-01-01");
        changed.due_date = Some("2027-01-01".into());
        s.sync_kev(&[changed], now).unwrap();
        let list = s.kev_entries(10).unwrap();
        assert_eq!(list[0].cve, "CVE-2021-0009", "newest dateAdded first");
        assert_eq!(list.iter().find(|e| e.cve == "CVE-2020-0001").unwrap().due_date.as_deref(), Some("2027-01-01"));
        assert!(s.kev_info_map().unwrap().contains_key("CVE-2021-0009"));
    }

    #[test]
    fn caches_report_their_age() {
        let mut s = Store::open_in_memory().unwrap();
        let t0 = OffsetDateTime::UNIX_EPOCH;
        s.osv_put("npm", "lodash", "1.0.0", "[]", t0).unwrap();
        let (json, age) = s.osv_cached("npm", "lodash", "1.0.0", t0 + time::Duration::hours(3)).unwrap().unwrap();
        assert_eq!((json.as_str(), age), ("[]", 3 * 3600));
        assert!(s.osv_cached("npm", "lodash", "2.0.0", t0).unwrap().is_none());
        s.latest_put("npm", "private-pkg", None, t0).unwrap();
        assert_eq!(s.latest_cached("npm", "private-pkg", t0).unwrap().unwrap().0, None, "a registry miss is cached too");
        assert_eq!(s.osv_cached_keys().unwrap().len(), 1);
    }

    #[test]
    fn epss_round_trips_and_feeds_threat_data() {
        let mut s = Store::open_in_memory().unwrap();
        let now = OffsetDateTime::now_utc();
        s.upsert_epss(&[EpssScore { cve: "CVE-2020-0001".into(), score: 0.5, percentile: 0.9 }], now).unwrap();
        s.sync_kev(&[entry("CVE-2020-0001", "2020-01-01")], now).unwrap();
        let t = s.threat_data().unwrap();
        assert!(t.is_kev("CVE-2020-0001") && t.epss_for("CVE-2020-0001") == Some(0.5));
        assert!(!t.lacks_exploit_data());
    }

    #[test]
    fn an_audit_that_found_nothing_replaces_the_previous_one_instead_of_leaving_it_behind() {
        use crate::report::ScanReport;
        use crate::scanner::HostResult;
        let mut s = Store::open_in_memory().unwrap();
        let row = |name: &str| DepRow {
            project: "web".into(),
            ecosystem: "npm".into(),
            name: name.into(),
            version: "1.0.0".into(),
            exact: true,
            vulnerable_range: None,
            fixed_version: Some("1.0.1".into()),
            advisory_ids: vec!["CVE-2099-1".into()],
            severity: Severity::High,
            kev: false,
            latest_version: None,
            outdated: false,
            source_file: "package-lock.json".into(),
            first_seen: OffsetDateTime::now_utc(),
        };
        let audit = |completed: &[&str]| -> ScanReport {
            let h = HostResult {
                host: "deps:web".into(),
                reachable: true,
                skipped_checks: vec![],
                errors: vec![],
                checks_completed: completed.iter().map(|c| c.to_string()).collect(),
                notes: vec![],
                manual_review: vec![],
                findings: vec![],
            };
            ScanReport::new("audit", OffsetDateTime::now_utc(), vec![h], vec![])
        };
        let mut a = audit(&["dependency-vuln"]);
        let id1 = s.save_scan_with(&mut a, None).unwrap().id;
        s.save_dependencies(id1, &[row("lodash")]).unwrap();
        assert_eq!(s.latest_dependencies(None).unwrap().len(), 1);

        // a clean audit: no rows, but it IS the latest answer
        let mut b = audit(&["dependency-vuln"]);
        s.save_scan_with(&mut b, None).unwrap();
        assert!(s.latest_dependencies(None).unwrap().is_empty(), "the fixed package must disappear");

        // an audit whose vulnerability check did not complete does not erase what we knew
        let mut c = audit(&[]);
        s.save_scan_with(&mut c, None).unwrap();
        let mut d = audit(&["dependency-vuln"]);
        let id4 = s.save_scan_with(&mut d, None).unwrap().id;
        s.save_dependencies(id4, &[row("express")]).unwrap();
        let mut e = audit(&[]);
        s.save_scan_with(&mut e, None).unwrap();
        let now: Vec<String> = s.latest_dependencies(None).unwrap().into_iter().map(|r| r.name).collect();
        assert_eq!(now, vec!["express".to_string()], "an incomplete run falls back to the last complete one");
    }
}
