//! OSV.dev client and advisory logic.
//!
//! Two calls, as in the OSV docs: `POST /v1/querybatch` says WHICH packages are affected (ids only), then
//! `POST /v1/query` fetches the full records for those. Written against real responses:
//! * a record's `affected[]` lists many unrelated packages (lodash-es, a RubyGems port, ...), so it is
//!   filtered to the queried package;
//! * the same advisory often appears as twins (GHSA-... and RUSTSEC-... / PYSEC-...), so records that share
//!   an id or alias are merged into one [`Advisory`];
//! * severity comes from `database_specific.severity` (GHSA labels), else a CVSS v3.x vector (computed
//!   here), else it is unknown (CVSS v4 is not computed).

use std::collections::BTreeSet;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use crate::feeds::FeedClient;
use crate::model::Severity;
use crate::threat::{cmp_ver, parse_version};

const BATCH: usize = 500;
const MAX_PAGES: usize = 20;

// ---- wire types (lenient: unknown fields are ignored) --------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvPackage {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub ecosystem: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_affected: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvRange {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub events: Vec<OsvEvent>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvAffected {
    #[serde(default)]
    pub package: OsvPackage,
    #[serde(default)]
    pub ranges: Vec<OsvRange>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvSeverity {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub score: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvVuln {
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub severity: Vec<OsvSeverity>,
    /// Only `severity` is ever read from here; kept as a raw value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_specific: Option<serde_json::Value>,
    #[serde(default)]
    pub affected: Vec<OsvAffected>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<String>,
}

// ---- network ------------------------------------------------------------------------------------------

/// Which of `pkgs` (ecosystem, name, version) have at least one vulnerability. Returns vuln ids per package.
pub async fn query_batch(feeds: &FeedClient, pkgs: &[(String, String, String)]) -> Result<Vec<Vec<String>>> {
    let url = format!("{}/v1/querybatch", feeds.config.osv.trim_end_matches('/'));
    let mut out = Vec::with_capacity(pkgs.len());
    for chunk in pkgs.chunks(BATCH) {
        let queries: Vec<_> = chunk
            .iter()
            .map(|(e, n, v)| serde_json::json!({ "package": { "name": n, "ecosystem": e }, "version": v }))
            .collect();
        let r = feeds.post_json(&url, &serde_json::json!({ "queries": queries }), "osv-batch").await?;
        if r.status != 200 {
            bail!("OSV returned HTTP {}", r.status);
        }
        let v: serde_json::Value = r.json()?;
        let results = v.get("results").and_then(|x| x.as_array()).ok_or_else(|| anyhow::anyhow!("OSV batch response has no `results`"))?;
        if results.len() != chunk.len() {
            bail!("OSV batch returned {} results for {} queries", results.len(), chunk.len());
        }
        for res in results {
            let ids = res
                .get("vulns")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|x| x.get("id").and_then(|i| i.as_str()).map(String::from)).collect())
                .unwrap_or_default();
            out.push(ids);
        }
    }
    Ok(out)
}

/// Full vulnerability records for one package version (follows `next_page_token`).
pub async fn query_full(feeds: &FeedClient, eco: &str, name: &str, version: &str) -> Result<Vec<OsvVuln>> {
    let url = format!("{}/v1/query", feeds.config.osv.trim_end_matches('/'));
    let mut all = Vec::new();
    let mut token: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut body = serde_json::json!({ "package": { "name": name, "ecosystem": eco }, "version": version });
        if let Some(t) = &token {
            body["page_token"] = serde_json::Value::String(t.clone());
        }
        let r = feeds.post_json(&url, &body, "osv-query").await?;
        if r.status != 200 {
            bail!("OSV returned HTTP {}", r.status);
        }
        let v: serde_json::Value = r.json()?;
        if let Some(arr) = v.get("vulns").and_then(|x| x.as_array()) {
            for item in arr {
                // one malformed record must not sink the rest
                if let Ok(vuln) = serde_json::from_value::<OsvVuln>(item.clone()) {
                    all.push(vuln);
                }
            }
        }
        match v.get("next_page_token").and_then(|t| t.as_str()).filter(|t| !t.is_empty()) {
            Some(t) => token = Some(t.to_string()),
            None => return Ok(all),
        }
    }
    Ok(all)
}

// ---- CVSS v3.x ----------------------------------------------------------------------------------------

fn roundup(x: f64) -> f64 {
    let i = (x * 100_000.0).round() as i64;
    if i % 10_000 == 0 {
        i as f64 / 100_000.0
    } else {
        ((i / 10_000) as f64 + 1.0) / 10.0
    }
}

/// CVSS v3.0 / v3.1 base score from a vector like `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
pub fn cvss3_base_score(vector: &str) -> Option<f32> {
    if !(vector.starts_with("CVSS:3.1/") || vector.starts_with("CVSS:3.0/")) {
        return None;
    }
    let m: std::collections::HashMap<&str, &str> = vector.split('/').skip(1).filter_map(|p| p.split_once(':')).collect();
    let scope_changed = match *m.get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let av = match *m.get("AV")? { "N" => 0.85, "A" => 0.62, "L" => 0.55, "P" => 0.2, _ => return None };
    let ac = match *m.get("AC")? { "L" => 0.77, "H" => 0.44, _ => return None };
    let pr = match (*m.get("PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *m.get("UI")? { "N" => 0.85, "R" => 0.62, _ => return None };
    let cia = |k: &str| -> Option<f64> { Some(match *m.get(k)? { "H" => 0.56, "L" => 0.22, "N" => 0.0, _ => return None }) };
    let iss = 1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?);
    let impact = if scope_changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15) } else { 6.42 * iss };
    let expl = 8.22 * av * ac * pr * ui;
    if impact <= 0.0 {
        return Some(0.0);
    }
    let raw = if scope_changed { (1.08 * (impact + expl)).min(10.0) } else { (impact + expl).min(10.0) };
    Some(roundup(raw) as f32)
}

pub fn band(score: f32) -> Severity {
    match score {
        s if s >= 9.0 => Severity::Critical,
        s if s >= 7.0 => Severity::High,
        s if s >= 4.0 => Severity::Medium,
        s if s > 0.0 => Severity::Low,
        _ => Severity::Info,
    }
}

/// Severity of one record. `None` when the record does not say (and is not CVSS v3.x).
pub fn severity_of(v: &OsvVuln) -> Option<(Severity, Option<f32>)> {
    if let Some(label) = v.database_specific.as_ref().and_then(|d| d.get("severity")).and_then(|s| s.as_str()) {
        let sev = match label.to_ascii_uppercase().as_str() {
            "CRITICAL" => Some(Severity::Critical),
            "HIGH" => Some(Severity::High),
            "MODERATE" | "MEDIUM" => Some(Severity::Medium),
            "LOW" => Some(Severity::Low),
            _ => None,
        };
        if let Some(s) = sev {
            let cvss = v.severity.iter().filter(|x| x.kind.starts_with("CVSS_V3")).find_map(|x| cvss3_base_score(&x.score));
            return Some((s, cvss));
        }
    }
    v.severity
        .iter()
        .filter(|x| x.kind.starts_with("CVSS_V3"))
        .find_map(|x| cvss3_base_score(&x.score))
        .map(|sc| (band(sc), Some(sc)))
}

// ---- advisories ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Advisory {
    /// Primary id first, then every other id and alias (GHSA / CVE / RUSTSEC / PYSEC / GO ...).
    pub ids: Vec<String>,
    pub cves: Vec<String>,
    pub summary: String,
    /// `None`: the advisory does not state one and it is not CVSS v3.x.
    pub severity: Option<Severity>,
    pub cvss: Option<f32>,
    /// First version that fixes it, when the advisory names one.
    pub fixed: Option<String>,
    /// `>= 4.0.0, < 4.17.21`
    pub range: Option<String>,
}

/// Is `a` the same package as `b` in this ecosystem? (PyPI and crates.io normalize names.)
pub fn same_package(eco: &str, a: &str, b: &str) -> bool {
    let norm = |s: &str| -> String {
        match eco {
            "PyPI" => s.to_ascii_lowercase().replace(['_', '.'], "-"),
            "crates.io" => s.to_ascii_lowercase().replace('_', "-"),
            "Packagist" | "npm" => s.to_ascii_lowercase(),
            _ => s.to_string(),
        }
    };
    norm(a) == norm(b)
}

struct Interval {
    introduced: Vec<u64>,
    introduced_raw: String,
    end: Option<(Vec<u64>, bool /* fixed (exclusive) vs last_affected (inclusive) */, String)>,
}

fn intervals(events: &[OsvEvent]) -> Vec<Interval> {
    let mut out = Vec::new();
    let mut open: Option<String> = None;
    for e in events {
        if let Some(i) = &e.introduced {
            if let Some(prev) = open.take() {
                out.push(Interval { introduced: parse_version(&prev), introduced_raw: prev, end: None });
            }
            open = Some(i.clone());
        } else if let Some(f) = e.fixed.as_ref().or(e.last_affected.as_ref()) {
            let intro = open.take().unwrap_or_else(|| "0".to_string());
            out.push(Interval {
                introduced: parse_version(&intro),
                introduced_raw: intro,
                end: Some((parse_version(f), e.fixed.is_some(), f.clone())),
            });
        }
    }
    if let Some(prev) = open {
        out.push(Interval { introduced: parse_version(&prev), introduced_raw: prev, end: None });
    }
    out
}

fn range_text(iv: &Interval) -> String {
    let from = if iv.introduced_raw == "0" || iv.introduced.iter().all(|n| *n == 0) { String::new() } else { format!(">= {}", iv.introduced_raw) };
    let to = match &iv.end {
        Some((_, true, raw)) => format!("< {raw}"),
        Some((_, false, raw)) => format!("<= {raw}"),
        None => String::new(),
    };
    match (from.is_empty(), to.is_empty()) {
        (true, true) => "all versions".to_string(),
        (false, true) => from,
        (true, false) => to,
        (false, false) => format!("{from}, {to}"),
    }
}

/// `(fixed version, vulnerable range text)` for `installed`, from the records' ranges for this package.
fn fix_for(eco: &str, name: &str, installed: &str, v: &OsvVuln) -> (Option<String>, Option<String>) {
    let inst = parse_version(installed);
    let mut candidates: Vec<(Option<String>, String)> = Vec::new();
    for a in v.affected.iter().filter(|a| a.package.ecosystem == eco && same_package(eco, &a.package.name, name)) {
        for r in a.ranges.iter().filter(|r| r.kind != "GIT") {
            let ivs = intervals(&r.events);
            let containing = ivs.iter().find(|iv| {
                !inst.is_empty()
                    && cmp_ver(&inst, &iv.introduced).is_ge()
                    && match &iv.end {
                        None => true,
                        Some((end, true, _)) => cmp_ver(&inst, end).is_lt(),
                        Some((end, false, _)) => cmp_ver(&inst, end).is_le(),
                    }
            });
            let pick = containing.or_else(|| ivs.first());
            if let Some(iv) = pick {
                let fixed = match &iv.end {
                    Some((_, true, raw)) => Some(raw.clone()),
                    _ => None,
                };
                candidates.push((fixed, range_text(iv)));
            }
        }
    }
    // several ranges (e.g. one per ecosystem tag): the highest fix covers them all
    candidates.sort_by(|a, b| match (&a.0, &b.0) {
        (Some(x), Some(y)) => cmp_ver(&parse_version(x), &parse_version(y)),
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    match candidates.pop() {
        Some((f, r)) => (f, Some(r)),
        None => (None, None),
    }
}

/// Turn the raw OSV records for `eco/name@version` into merged advisories.
pub fn advisories_for(eco: &str, name: &str, version: &str, vulns: &[OsvVuln]) -> Vec<Advisory> {
    let live: Vec<&OsvVuln> = vulns.iter().filter(|v| v.withdrawn.is_none()).collect();

    // union-find over records that share any id or alias
    let n = live.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(p: &mut Vec<usize>, x: usize) -> usize {
        if p[x] != x {
            let r = find(p, p[x]);
            p[x] = r;
        }
        p[x]
    }
    let mut owner: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (i, v) in live.iter().enumerate() {
        for id in std::iter::once(&v.id).chain(v.aliases.iter()) {
            match owner.get(id) {
                Some(&j) => {
                    let (a, b) = (find(&mut parent, i), find(&mut parent, j));
                    if a != b {
                        parent[a] = b;
                    }
                }
                None => {
                    owner.insert(id.clone(), i);
                }
            }
        }
    }
    let mut groups: std::collections::BTreeMap<usize, Vec<usize>> = std::collections::BTreeMap::new();
    for i in 0..n {
        let r = find(&mut parent, i);
        groups.entry(r).or_default().push(i);
    }

    let mut out = Vec::new();
    for members in groups.values() {
        let recs: Vec<&&OsvVuln> = members.iter().map(|&i| &live[i]).collect();
        let primary = recs[0].id.clone();
        let mut ids: BTreeSet<String> = BTreeSet::new();
        for r in &recs {
            ids.insert(r.id.clone());
            ids.extend(r.aliases.iter().cloned());
        }
        ids.remove(&primary);
        let mut all_ids = vec![primary];
        all_ids.extend(ids);
        let cves: Vec<String> = all_ids.iter().filter(|i| i.to_ascii_uppercase().starts_with("CVE-")).map(|i| i.to_ascii_uppercase()).collect();

        let mut best: Option<(Severity, Option<f32>)> = None;
        for r in &recs {
            if let Some((s, c)) = severity_of(r) {
                if best.is_none_or(|(bs, _)| s > bs) {
                    best = Some((s, c));
                }
            }
        }
        // the highest fix across the group covers every member
        let mut fixed: Option<String> = None;
        let mut range: Option<String> = None;
        for r in &recs {
            let (f, rg) = fix_for(eco, name, version, r);
            let better = match (&fixed, &f) {
                (None, Some(_)) => true,
                (Some(cur), Some(new)) => cmp_ver(&parse_version(new), &parse_version(cur)).is_gt(),
                _ => false,
            };
            if better || range.is_none() {
                if f.is_some() || fixed.is_none() {
                    fixed = f.or(fixed);
                }
                range = rg.or(range);
            }
        }
        let summary = recs.iter().find_map(|r| r.summary.clone().filter(|s| !s.trim().is_empty())).unwrap_or_default();
        out.push(Advisory { ids: all_ids, cves, summary, severity: best.map(|b| b.0), cvss: best.and_then(|b| b.1), fixed, range });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vuln(json: serde_json::Value) -> OsvVuln {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn cvss3_known_vectors() {
        let s = |v: &str| cvss3_base_score(v).unwrap();
        assert_eq!(s("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8);
        assert_eq!(s("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0);
        assert_eq!(s("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1);
        assert_eq!(s("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), 7.5);
        assert_eq!(s("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"), 7.8);
        assert_eq!(s("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"), 7.5);
        assert_eq!(s("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0);
        assert_eq!(s("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"), 1.6);
    }

    #[test]
    fn cvss3_rejects_v4_and_garbage() {
        assert!(cvss3_base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N").is_none());
        assert!(cvss3_base_score("nonsense").is_none());
        assert!(cvss3_base_score("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").is_none());
        assert!(cvss3_base_score("CVSS:3.1/AV:N").is_none());
    }

    #[test]
    fn bands() {
        assert_eq!([band(9.8), band(7.0), band(4.0), band(3.9), band(0.0)], [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info]);
    }

    #[test]
    fn severity_prefers_the_ghsa_label_then_cvss_then_unknown() {
        let labelled = vuln(serde_json::json!({"id":"A","database_specific":{"severity":"MODERATE"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}));
        assert_eq!(severity_of(&labelled), Some((Severity::Medium, Some(9.8))), "the GitHub label wins, the score is kept for display");
        let cvss_only = vuln(serde_json::json!({"id":"B","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}));
        assert_eq!(severity_of(&cvss_only), Some((Severity::Critical, Some(9.8))));
        let v4_only = vuln(serde_json::json!({"id":"C","severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}));
        assert_eq!(severity_of(&v4_only), None, "v4 is not computed: unknown, never guessed");
        assert_eq!(severity_of(&vuln(serde_json::json!({"id":"D"}))), None);
    }

    fn lodash_like() -> OsvVuln {
        // shape taken from a real OSV record: many unrelated packages under one advisory
        vuln(serde_json::json!({
            "id":"GHSA-test-0001","aliases":["CVE-2099-0001"],"summary":"ReDoS in lodash","database_specific":{"severity":"MODERATE"},
            "affected":[
              {"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"4.0.0"},{"fixed":"4.17.21"}]}]},
              {"package":{"name":"lodash-es","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"4.0.0"},{"fixed":"4.17.21"}]}]},
              {"package":{"name":"lodash.trim","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"4.0.0"},{"last_affected":"4.5.1"}]}]},
              {"package":{"name":"lodash-rails","ecosystem":"RubyGems"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"4.0.0"},{"fixed":"9.9.9"}]}]}
            ]}))
    }

    #[test]
    fn only_the_queried_package_contributes_range_and_fix() {
        let a = advisories_for("npm", "lodash", "4.17.15", &[lodash_like()]);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].fixed.as_deref(), Some("4.17.21"), "not 9.9.9 from the RubyGems entry");
        assert_eq!(a[0].range.as_deref(), Some(">= 4.0.0, < 4.17.21"));
        assert_eq!(a[0].severity, Some(Severity::Medium));
        assert_eq!(a[0].cves, vec!["CVE-2099-0001".to_string()]);
        assert_eq!(a[0].ids[0], "GHSA-test-0001");
    }

    #[test]
    fn last_affected_means_no_known_fix() {
        let a = advisories_for("npm", "lodash.trim", "4.5.0", &[lodash_like()]);
        assert_eq!(a[0].fixed, None);
        assert_eq!(a[0].range.as_deref(), Some(">= 4.0.0, <= 4.5.1"));
    }

    #[test]
    fn ghsa_and_rustsec_twins_merge_into_one_advisory() {
        let ghsa = vuln(serde_json::json!({"id":"GHSA-test-0002","aliases":["CVE-2099-0002"],"database_specific":{"severity":"HIGH"},
            "affected":[{"package":{"name":"time","ecosystem":"crates.io"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0.2.7"},{"fixed":"0.2.23"}]}]}]}));
        let rustsec = vuln(serde_json::json!({"id":"RUSTSEC-2099-0001","aliases":["CVE-2099-0002","GHSA-test-0002"],"summary":"Potential segfault in the time crate",
            "affected":[{"package":{"name":"time","ecosystem":"crates.io"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0.0.0-0"},{"fixed":"0.2.0"},{"introduced":"0.2.7-0"},{"fixed":"0.2.23"}]}]}]}));
        let other = vuln(serde_json::json!({"id":"RUSTSEC-2099-0007","affected":[{"package":{"name":"time","ecosystem":"crates.io"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0.0.0-0"},{"fixed":"0.3.0"}]}]}]}));
        let a = advisories_for("crates.io", "time", "0.2.10", &[ghsa, rustsec, other]);
        assert_eq!(a.len(), 2, "the twins merge, the unrelated advisory stays separate: {a:#?}");
        let merged = a.iter().find(|x| x.ids.contains(&"RUSTSEC-2099-0001".to_string())).unwrap();
        assert!(merged.ids.contains(&"GHSA-test-0002".to_string()) && merged.ids.contains(&"CVE-2099-0002".to_string()));
        assert_eq!(merged.severity, Some(Severity::High), "severity comes from whichever twin states one");
        assert_eq!(merged.summary, "Potential segfault in the time crate");
        assert_eq!(merged.fixed.as_deref(), Some("0.2.23"), "the interval that contains 0.2.10");
        assert_eq!(a.iter().find(|x| x.ids[0] == "RUSTSEC-2099-0007").unwrap().severity, None);
    }

    #[test]
    fn multi_interval_ranges_pick_the_interval_that_contains_the_installed_version() {
        let v = vuln(serde_json::json!({"id":"X-1","affected":[{"package":{"name":"p","ecosystem":"PyPI"},
            "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"1.4"},{"introduced":"2.0"},{"fixed":"2.3"}]}]}]}));
        assert_eq!(advisories_for("PyPI", "P", "2.1", std::slice::from_ref(&v))[0].fixed.as_deref(), Some("2.3"));
        assert_eq!(advisories_for("PyPI", "p", "1.2", std::slice::from_ref(&v))[0].fixed.as_deref(), Some("1.4"));
    }

    #[test]
    fn withdrawn_records_are_ignored_and_git_ranges_are_skipped() {
        let w = vuln(serde_json::json!({"id":"W-1","withdrawn":"2024-01-01T00:00:00Z"}));
        assert!(advisories_for("npm", "x", "1.0.0", &[w]).is_empty());
        let g = vuln(serde_json::json!({"id":"G-1","affected":[{"package":{"name":"x","ecosystem":"npm"},"ranges":[{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc123def"}]}]}]}));
        let a = advisories_for("npm", "x", "1.0.0", &[g]);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].fixed, None, "a commit hash is not an upgrade target");
    }

    #[test]
    fn package_name_normalization() {
        assert!(same_package("PyPI", "Django_Thing", "django-thing"));
        assert!(same_package("crates.io", "serde_json", "serde-json"));
        assert!(same_package("Packagist", "Symfony/Console", "symfony/console"));
        assert!(!same_package("RubyGems", "Rack", "rack"));
        assert!(!same_package("npm", "lodash", "lodash-es"));
    }

    #[test]
    fn records_round_trip_through_the_cache_slimly() {
        let v = lodash_like();
        let json = serde_json::to_string(&v).unwrap();
        let back: OsvVuln = serde_json::from_str(&json).unwrap();
        assert_eq!(back.id, v.id);
        assert_eq!(advisories_for("npm", "lodash", "4.17.15", &[back])[0].fixed.as_deref(), Some("4.17.21"));
    }
}
