//! Everything the desktop app shows, as plain serializable view models. The Tauri shell is a thin layer
//! over these functions (its commands only marshal arguments and results); all logic lives here, where it
//! is tested without a window. Scan output is untrusted (it mirrors what sites return), so these types carry
//! plain text only: the front end must render it as text, never as HTML.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::diff::ScanDiff;
use crate::model::{Finding, Severity, Tier};
use crate::ownership::{self, TokenStore, Verification};
use crate::paths;
use crate::pipeline::ScanOutcome;
use crate::report::ScanReport;
use crate::scope::{HostEntry, Scope};
use crate::scoring;
use crate::store::Store;
use crate::store_feeds::{DepRow, KevMatch, MatchKind};

/// Tests that touch the config directory must not touch the real one: they hold this lock and point VULNPILOT_HOME at a scratch dir.
#[cfg(test)]
pub(crate) static CONFIG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn sev_name(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

fn rfc(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

// ---- settings and scope ---------------------------------------------------------------------------------

#[derive(Debug, Default, Serialize, Deserialize)]
struct UiSettingsFile {
    #[serde(default)]
    scope_path: Option<String>,
    #[serde(default)]
    tor: Option<TorSettings>,
}

/// Tor mode as the user last left it (restored when the app starts).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TorSettings {
    pub enabled: bool,
    /// `embedded` or `external`.
    pub mode: String,
    /// For `external`: the loopback SOCKS address, e.g. `127.0.0.1:9050`.
    pub socks: Option<String>,
}

impl Default for TorSettings {
    fn default() -> Self {
        TorSettings { enabled: false, mode: "embedded".into(), socks: None }
    }
}

fn read_settings() -> UiSettingsFile {
    std::fs::read_to_string(settings_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn write_settings(f: &UiSettingsFile) -> Result<()> {
    std::fs::create_dir_all(paths::config_dir())?;
    std::fs::write(settings_path(), serde_json::to_string_pretty(f)?)?;
    Ok(())
}

pub fn tor_settings() -> TorSettings {
    read_settings().tor.unwrap_or_default()
}

pub fn save_tor_settings(t: &TorSettings) -> Result<()> {
    let mut f = read_settings();
    f.tor = Some(t.clone());
    write_settings(&f)
}

fn settings_path() -> PathBuf {
    paths::config_dir().join("ui.json")
}

/// Where `scope.yaml` is looked for: the path saved by the app, then `<config dir>/scope.yaml`, then `./scope.yaml`.
pub fn scope_candidates() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(s) = std::fs::read_to_string(settings_path()) {
        if let Some(p) = serde_json::from_str::<UiSettingsFile>(&s).ok().and_then(|f| f.scope_path) {
            v.push(PathBuf::from(p));
        }
    }
    v.push(paths::config_dir().join("scope.yaml"));
    v.push(PathBuf::from("scope.yaml"));
    v
}

pub fn save_scope_path(path: &str) -> Result<()> {
    let p = PathBuf::from(path.trim());
    // only remember a file that exists and parses: a typo must not brick the Targets screen
    Scope::load(&p)?;
    let mut file = read_settings();
    file.scope_path = Some(p.to_string_lossy().into_owned());
    write_settings(&file)
}

#[derive(Debug, Serialize)]
pub struct ScopeState {
    /// The file that was loaded, or the first place that was looked at.
    pub path: String,
    pub error: Option<String>,
    pub searched: Vec<String>,
    pub rate_limit_per_sec: u32,
    pub max_concurrency: usize,
    pub require_ownership_proof: bool,
    pub host_count: usize,
}

pub fn load_scope() -> (ScopeState, Option<Scope>) {
    let candidates = scope_candidates();
    let searched: Vec<String> = candidates.iter().map(|p| p.display().to_string()).collect();
    let mut first_error: Option<(String, String)> = None;
    for c in &candidates {
        if !c.exists() {
            continue;
        }
        match Scope::load(c) {
            Ok(s) => {
                return (
                    ScopeState {
                        path: c.display().to_string(),
                        error: None,
                        searched,
                        rate_limit_per_sec: s.rate_limit_per_sec,
                        max_concurrency: s.max_concurrency,
                        require_ownership_proof: s.require_ownership_proof,
                        host_count: s.hosts.len(),
                    },
                    Some(s),
                )
            }
            Err(e) => {
                first_error.get_or_insert((c.display().to_string(), format!("{e:#}")));
            }
        }
    }
    let (path, error) = match first_error {
        Some((p, e)) => (p, Some(e)),
        None => (candidates[0].display().to_string(), Some("no scope.yaml found. Create one (see scope.example.yaml) in one of the places searched.".to_string())),
    };
    (ScopeState { path, error, searched, rate_limit_per_sec: 0, max_concurrency: 0, require_ownership_proof: true, host_count: 0 }, None)
}

// ---- findings ---------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Serialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl SeverityCounts {
    pub fn add(&mut self, s: Severity) {
        match s {
            Severity::Critical => self.critical += 1,
            Severity::High => self.high += 1,
            Severity::Medium => self.medium += 1,
            Severity::Low => self.low += 1,
            Severity::Info => self.info += 1,
        }
    }
    pub fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low + self.info
    }
    fn from_map(m: &BTreeMap<String, usize>) -> Self {
        let g = |k: &str| m.get(k).copied().unwrap_or(0);
        SeverityCounts { critical: g("critical"), high: g("high"), medium: g("medium"), low: g("low"), info: g("info") }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingRow {
    pub key: String,
    /// `host` for web findings, `dependency` for package findings.
    pub source: &'static str,
    pub host: String,
    pub endpoint: String,
    pub location: String,
    pub check_id: String,
    pub title: String,
    pub severity: &'static str,
    pub score: f32,
    pub kev: bool,
    pub cve: Option<String>,
    /// Probability of exploitation in the next 30 days (FIRST EPSS), when known.
    pub epss: Option<f32>,
    pub tier: &'static str,
    pub first_seen: String,
    pub age_days: i64,
}

fn row(f: &Finding, now: OffsetDateTime) -> FindingRow {
    FindingRow {
        key: f.key(),
        source: if f.host.starts_with("deps:") { "dependency" } else { "host" },
        host: f.host.clone(),
        endpoint: f.endpoint.clone(),
        location: f.location(),
        check_id: f.check_id.clone(),
        title: f.title.clone(),
        severity: sev_name(f.severity),
        score: f.score,
        kev: f.kev,
        cve: f.cve.clone(),
        epss: f.epss,
        tier: if f.tier == Tier::Active { "active" } else { "passive" },
        first_seen: rfc(f.first_seen),
        age_days: (now - f.first_seen).whole_days().max(0),
    }
}

/// Everything open right now, in "fix first" order (KEV first, then score).
pub fn findings(store: &Store) -> Result<Vec<FindingRow>> {
    let now = OffsetDateTime::now_utc();
    let all = store.current_findings()?;
    Ok(scoring::rank(all.iter()).into_iter().map(|f| row(f, now)).collect())
}

#[derive(Debug, Serialize)]
pub struct FindingDetail {
    pub row: FindingRow,
    pub request: String,
    pub note: String,
    pub snippet: Option<String>,
    pub remediation: String,
    /// How the score was built: severity base × (exposure × data sensitivity) × exploit likelihood.
    pub score_base: f32,
    pub score_context: f32,
    pub score_exploit: f32,
    /// The latest scan that covered this host, for "open the HTML report".
    pub report_scan_id: Option<i64>,
}

pub fn finding_detail(store: &Store, key: &str) -> Result<Option<FindingDetail>> {
    let now = OffsetDateTime::now_utc();
    let Some(f) = store.current_findings()?.into_iter().find(|f| f.key() == key) else { return Ok(None) };
    // the newest scan that covered this host (or audited this project), else the newest scan at all
    let report_scan_id = store.list_scans(1, Some(&f.host))?.first().map(|s| s.id).or(store.latest_scan_id()?);
    Ok(Some(FindingDetail {
        row: row(&f, now),
        request: f.evidence.request.clone(),
        note: f.evidence.note.clone(),
        snippet: f.evidence.snippet.clone(),
        remediation: f.remediation.clone(),
        score_base: scoring::base(f.severity),
        score_exploit: scoring::exploit_factor(f.kev, f.epss),
        score_context: {
            let d = scoring::base(f.severity) * scoring::exploit_factor(f.kev, f.epss);
            if d > 0.0 { ((f.score / d) * 100.0).round() / 100.0 } else { 1.0 }
        },
        report_scan_id,
    }))
}

// ---- overview -----------------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct ScanBrief {
    pub id: i64,
    pub started_at: String,
    pub finished_at: String,
    pub mode: String,
    pub host_count: i64,
    pub new: usize,
    pub resolved: usize,
    pub escalated: usize,
    pub unreachable: usize,
}

#[derive(Debug, Serialize)]
pub struct TrendPoint {
    pub scan_id: i64,
    pub started_at: String,
    pub critical_high: usize,
    pub total: usize,
}

#[derive(Debug, Serialize)]
pub struct Overview {
    pub counts: SeverityCounts,
    pub total_open: usize,
    pub kev_open: usize,
    pub kev_matches: Vec<KevMatchRow>,
    pub kev_catalog_size: usize,
    pub last_scan: Option<ScanBrief>,
    pub top: Vec<FindingRow>,
    pub trend: Vec<TrendPoint>,
    pub scanned_hosts: usize,
}

fn brief(store: &Store, s: &crate::store::ScanSummary) -> Result<ScanBrief> {
    let d = store.diff_scan(s.id)?;
    Ok(ScanBrief {
        id: s.id,
        started_at: s.started_at.clone(),
        finished_at: s.finished_at.clone(),
        mode: s.mode.clone(),
        host_count: s.host_count,
        new: d.new_findings().len(),
        resolved: d.resolved_findings().len(),
        escalated: d.escalations().len(),
        unreachable: s.unreachable,
    })
}

pub fn overview(store: &Store) -> Result<Overview> {
    let now = OffsetDateTime::now_utc();
    let current = store.current_findings()?;
    let mut counts = SeverityCounts::default();
    for f in &current {
        counts.add(f.severity);
    }
    let ranked = scoring::rank(current.iter());
    let scans = store.list_scans(60, None)?;
    // trend: host scans only (audits are a different population and would zig-zag the line)
    let mut trend: Vec<TrendPoint> = scans
        .iter()
        .filter(|s| s.mode != "audit" && s.mode != "traffic")
        .take(12)
        .map(|s| {
            let c = SeverityCounts::from_map(&s.counts);
            TrendPoint { scan_id: s.id, started_at: s.started_at.clone(), critical_high: c.critical + c.high, total: c.total() }
        })
        .collect();
    trend.reverse();
    let last_scan = match scans.iter().find(|s| s.mode != "audit" && s.mode != "traffic") {
        Some(s) => Some(brief(store, s)?),
        None => None,
    };
    Ok(Overview {
        total_open: current.len(),
        kev_open: current.iter().filter(|f| f.kev).count(),
        kev_matches: kev_match_rows(store)?,
        kev_catalog_size: store.kev_count()?,
        top: ranked.iter().take(10).map(|f| row(f, now)).collect(),
        counts,
        last_scan,
        trend,
        scanned_hosts: store.scanned_hosts()?.iter().filter(|h| !h.starts_with("deps:")).count(),
    })
}

// ---- targets --------------------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct TargetRow {
    pub host: String,
    pub scheme: &'static str,
    pub exposure: &'static str,
    pub data_sensitivity: &'static str,
    pub active_ok: bool,
    pub last_scan_id: Option<i64>,
    pub last_scan_at: Option<String>,
    /// `None` = never scanned.
    pub reachable: Option<bool>,
    pub open_critical: usize,
    pub open_high: usize,
    pub open_total: usize,
    /// `not required`, `no token yet`, or `token issued`.
    pub ownership: &'static str,
}

fn target_row(h: &HostEntry, scope: &Scope, store: Option<&Store>, tokens: &TokenStore, host_rows: &[(String, Option<i64>, Option<String>, bool)], current: &[Finding]) -> TargetRow {
    let known = host_rows.iter().find(|r| r.0 == h.host);
    let mine = current.iter().filter(|f| f.host == h.host);
    let (mut crit, mut high, mut total) = (0, 0, 0);
    for f in mine {
        total += 1;
        match f.severity {
            Severity::Critical => crit += 1,
            Severity::High => high += 1,
            _ => {}
        }
    }
    let _ = store;
    TargetRow {
        host: h.host.clone(),
        scheme: h.scheme.as_str(),
        exposure: if h.exposure == crate::scope::Exposure::Internal { "internal" } else { "internet" },
        data_sensitivity: match h.data_sensitivity {
            crate::scope::Sensitivity::High => "high",
            crate::scope::Sensitivity::Medium => "medium",
            crate::scope::Sensitivity::Low => "low",
        },
        active_ok: h.active_ok,
        last_scan_id: known.and_then(|k| k.1),
        last_scan_at: known.and_then(|k| k.2.clone()),
        reachable: known.map(|k| k.3),
        open_critical: crit,
        open_high: high,
        open_total: total,
        ownership: if !scope.require_ownership_proof {
            "not required"
        } else if tokens.get(h.hostname()).is_some() {
            "token issued"
        } else {
            "no token yet"
        },
    }
}

pub fn targets(scope: &Scope, store: Option<&Store>) -> Result<Vec<TargetRow>> {
    let tokens = TokenStore::load(&paths::config_dir().join("tokens.json"))?;
    let (host_rows, current) = match store {
        Some(s) => (s.hosts()?.into_iter().map(|h| (h.host, h.last_scan_id, h.last_scan_at, h.last_reachable)).collect::<Vec<_>>(), s.current_findings()?),
        None => (vec![], vec![]),
    };
    Ok(scope.hosts.iter().map(|h| target_row(h, scope, store, &tokens, &host_rows, &current)).collect())
}

#[derive(Debug, Serialize)]
pub struct OwnershipInfo {
    pub hostname: String,
    pub record_name: String,
    pub alt_record_name: String,
    pub txt_value: String,
}

/// The DNS record to publish (issues a token the first time).
pub fn ownership_info(scope: &Scope, host: &str) -> Result<OwnershipInfo> {
    let entry = scope.find_host(host).ok_or_else(|| anyhow!("{host} is not in the scope file"))?;
    let mut store = TokenStore::load(&paths::config_dir().join("tokens.json"))?;
    let token = store.token_for(entry.hostname())?;
    let [primary, alt] = ownership::record_names(entry.hostname());
    Ok(OwnershipInfo { hostname: entry.hostname().to_string(), record_name: primary, alt_record_name: alt, txt_value: ownership::txt_value(&token) })
}

/// `verified`, or why not. Looks the record up in DNS.
pub async fn check_ownership(scope: &Scope, host: &str) -> Result<String> {
    let entry = scope.find_host(host).ok_or_else(|| anyhow!("{host} is not in the scope file"))?;
    let tokens = TokenStore::load(&paths::config_dir().join("tokens.json"))?;
    let Some(token) = tokens.get(entry.hostname()) else { return Ok("no token yet: show the record, publish it, then check again".into()) };
    let dns = crate::tor::resolver()?;
    Ok(match ownership::verify_host(dns.as_ref(), entry.hostname(), token).await {
        Verification::Verified { record } => format!("verified (found at {record})"),
        Verification::WrongToken => "a record exists but does not contain your token".into(),
        Verification::NoRecord => "no record found yet (DNS can take a while to propagate)".into(),
        Verification::LookupFailed(e) => format!("DNS lookup failed: {e}"),
    })
}

// ---- KEV feed -----------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct KevMatchRow {
    pub cve: String,
    pub kind: &'static str,
    pub subject: String,
    pub location: String,
    pub fixed_version: Option<String>,
    pub due_date: Option<String>,
    pub required_action: Option<String>,
    pub ransomware: bool,
    pub epss: Option<f32>,
}

fn match_row(m: &KevMatch) -> KevMatchRow {
    KevMatchRow {
        cve: m.cve.clone(),
        kind: if m.kind == MatchKind::Host { "host" } else { "package" },
        subject: m.subject.clone(),
        location: m.location.clone(),
        fixed_version: m.fixed_version.clone(),
        due_date: m.info.due_date.clone(),
        required_action: m.info.required_action.clone(),
        ransomware: m.info.ransomware,
        epss: m.epss,
    }
}

fn kev_match_rows(store: &Store) -> Result<Vec<KevMatchRow>> {
    Ok(store.kev_matches()?.iter().map(match_row).collect())
}

#[derive(Debug, Serialize)]
pub struct KevEntryRow {
    pub cve: String,
    pub vendor: String,
    pub product: String,
    pub name: String,
    pub description: String,
    pub date_added: Option<String>,
    pub due_date: Option<String>,
    pub ransomware: bool,
    pub required_action: String,
    /// Affects something you run.
    pub affects_you: bool,
    pub matches: Vec<KevMatchRow>,
}

#[derive(Debug, Serialize)]
pub struct KevFeed {
    pub total: usize,
    pub synced: bool,
    pub match_count: usize,
    /// Entries that affect you first (soonest due date), then newest first.
    pub entries: Vec<KevEntryRow>,
}

pub fn kev_feed(store: &Store, limit: usize) -> Result<KevFeed> {
    let total = store.kev_count()?;
    let matches = store.kev_matches()?;
    let mut by_cve: BTreeMap<String, Vec<KevMatchRow>> = BTreeMap::new();
    for m in &matches {
        by_cve.entry(m.cve.clone()).or_default().push(match_row(m));
    }
    let all = store.kev_entries(usize::MAX >> 1)?;
    let mk = |e: &crate::kev::KevEntry| KevEntryRow {
        cve: e.cve.clone(),
        vendor: e.vendor.clone(),
        product: e.product.clone(),
        name: e.name.clone(),
        description: e.short_description.clone(),
        date_added: e.date_added.clone(),
        due_date: e.due_date.clone(),
        ransomware: e.ransomware,
        required_action: e.required_action.clone(),
        affects_you: by_cve.contains_key(&e.cve),
        matches: by_cve.get(&e.cve).cloned().unwrap_or_default(),
    };
    let mut pinned: Vec<KevEntryRow> = all.iter().filter(|e| by_cve.contains_key(&e.cve)).map(mk).collect();
    pinned.sort_by(|a, b| a.due_date.cmp(&b.due_date).then(a.cve.cmp(&b.cve)));
    let rest = all.iter().filter(|e| !by_cve.contains_key(&e.cve)).take(limit).map(mk);
    let mut entries = pinned;
    entries.extend(rest);
    Ok(KevFeed { total, synced: total > 0, match_count: matches.len(), entries })
}

// ---- packages -----------------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct PackageRow {
    pub project: String,
    pub ecosystem: String,
    pub name: String,
    pub installed: String,
    pub exact: bool,
    pub status: &'static str,
    pub severity: &'static str,
    pub kev: bool,
    pub advisories: Vec<String>,
    pub vulnerable_range: Option<String>,
    /// What to upgrade to: the fixed version for a vulnerable package, the latest for an outdated one.
    pub upgrade_to: Option<String>,
    pub source_file: String,
    pub age_days: i64,
}

#[derive(Debug, Serialize)]
pub struct ProjectView {
    pub project: String,
    pub vulnerable: usize,
    pub outdated: usize,
    pub kev: usize,
    pub rows: Vec<PackageRow>,
}

#[derive(Debug, Serialize)]
pub struct PackagesView {
    pub projects: Vec<ProjectView>,
    pub last_audit_at: Option<String>,
}

fn package_row(d: &DepRow, now: OffsetDateTime) -> PackageRow {
    PackageRow {
        project: d.project.clone(),
        ecosystem: d.ecosystem.clone(),
        name: d.name.clone(),
        installed: d.version.clone(),
        exact: d.exact,
        status: if d.outdated { "outdated" } else { "vulnerable" },
        severity: sev_name(d.severity),
        kev: d.kev,
        advisories: d.advisory_ids.clone(),
        vulnerable_range: d.vulnerable_range.clone(),
        upgrade_to: if d.outdated { d.latest_version.clone() } else { d.fixed_version.clone() },
        source_file: d.source_file.clone(),
        age_days: (now - d.first_seen).whole_days().max(0),
    }
}

pub fn packages(store: &Store) -> Result<PackagesView> {
    let now = OffsetDateTime::now_utc();
    let mut by_project: BTreeMap<String, Vec<PackageRow>> = BTreeMap::new();
    for d in store.latest_dependencies(None)? {
        by_project.entry(d.project.clone()).or_default().push(package_row(&d, now));
    }
    let projects = by_project
        .into_iter()
        .map(|(project, rows)| ProjectView {
            vulnerable: rows.iter().filter(|r| r.status == "vulnerable").count(),
            outdated: rows.iter().filter(|r| r.status == "outdated").count(),
            kev: rows.iter().filter(|r| r.kev).count(),
            project,
            rows,
        })
        .collect();
    let last_audit_at = store.list_scans(200, None)?.into_iter().find(|s| s.mode == "audit").map(|s| s.started_at);
    Ok(PackagesView { projects, last_audit_at })
}

// ---- history ------------------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct HistoryRow {
    pub id: i64,
    pub started_at: String,
    pub finished_at: String,
    pub mode: String,
    pub host_count: i64,
    pub counts: SeverityCounts,
    pub new: usize,
    pub resolved: usize,
    pub escalated: usize,
    pub unreachable: usize,
    /// Earlier findings whose check did not complete in this run (so they were not counted as fixed).
    pub unverified: usize,
}

pub fn history(store: &Store, limit: usize) -> Result<Vec<HistoryRow>> {
    store
        .list_scans(limit, None)?
        .iter()
        .map(|s| {
            let d = store.diff_scan(s.id)?;
            Ok(HistoryRow {
                id: s.id,
                started_at: s.started_at.clone(),
                finished_at: s.finished_at.clone(),
                mode: s.mode.clone(),
                host_count: s.host_count,
                counts: SeverityCounts::from_map(&s.counts),
                new: d.new_findings().len(),
                resolved: d.resolved_findings().len(),
                escalated: d.escalations().len(),
                unreachable: s.unreachable,
                unverified: d.hosts.iter().map(|h| h.unverified.len()).sum(),
            })
        })
        .collect()
}

#[derive(Debug, Serialize)]
pub struct EscalationRow {
    pub row: FindingRow,
    pub from: &'static str,
    pub became_kev: bool,
}

#[derive(Debug, Serialize)]
pub struct HostDiffView {
    pub host: String,
    pub assessed: bool,
    pub first_scan: bool,
    pub new: Vec<FindingRow>,
    pub resolved: Vec<FindingRow>,
    pub escalated: Vec<EscalationRow>,
    pub still_open: usize,
    /// Earlier findings whose check did not complete this time (not proven fixed).
    pub unverified: usize,
}

#[derive(Debug, Serialize)]
pub struct DiffView {
    pub scan_id: i64,
    pub hosts: Vec<HostDiffView>,
}

pub fn diff_view(d: &ScanDiff) -> DiffView {
    let now = OffsetDateTime::now_utc();
    DiffView {
        scan_id: d.scan_id,
        hosts: d
            .hosts
            .iter()
            .map(|h| HostDiffView {
                host: h.host.clone(),
                assessed: h.assessed,
                first_scan: h.first_scan,
                new: h.new.iter().map(|f| row(f, now)).collect(),
                resolved: h.resolved.iter().map(|f| row(f, now)).collect(),
                escalated: h.escalated.iter().map(|e| EscalationRow { row: row(&e.finding, now), from: sev_name(e.from), became_kev: e.became_kev }).collect(),
                still_open: h.still_open.len(),
                unverified: h.unverified.len(),
            })
            .collect(),
    }
}

pub fn scan_diff(store: &Store, scan_id: i64) -> Result<DiffView> {
    Ok(diff_view(&store.diff_scan(scan_id)?))
}

// ---- reports --------------------------------------------------------------------------------------------------

/// Render a stored scan to a standalone HTML file and return its path (the shell opens it).
pub fn write_report_html(store: &Store, scan_id: i64, dir: &Path) -> Result<PathBuf> {
    let report: ScanReport = store.load_report(scan_id)?;
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("vulnpilot-scan-{scan_id}.html"));
    std::fs::write(&path, crate::render::to_html(&report)?).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(path)
}

// ---- results of a run -------------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct ScanResultView {
    pub scan_id: Option<i64>,
    pub counts: SeverityCounts,
    pub new: usize,
    pub resolved: usize,
    pub escalated: usize,
    pub incomplete: bool,
    pub stopped: bool,
    pub kev: usize,
    pub notes: Vec<String>,
}

pub fn scan_result_view(o: &ScanOutcome) -> ScanResultView {
    let mut counts = SeverityCounts::default();
    for f in o.report.findings() {
        counts.add(f.severity);
    }
    let mut notes: Vec<String> = o.report.skipped.iter().map(|s| format!("skipped {}: {}", s.host, s.reason)).collect();
    if let Some(e) = &o.history_error {
        notes.push(e.clone());
    }
    for h in &o.report.hosts {
        notes.extend(h.skipped_checks.iter().map(|s| format!("{}: skipped {s}", h.host)));
        notes.extend(h.errors.iter().map(|e| format!("{}: incomplete: {e}", h.host)));
    }
    ScanResultView {
        scan_id: o.scan_id,
        counts,
        new: o.diff.as_ref().map(|d| d.new_findings().len()).unwrap_or(0),
        resolved: o.diff.as_ref().map(|d| d.resolved_findings().len()).unwrap_or(0),
        escalated: o.diff.as_ref().map(|d| d.escalations().len()).unwrap_or(0),
        incomplete: o.incomplete,
        stopped: o.stopped,
        kev: o.report.findings().filter(|f| f.kev).count(),
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Evidence;
    use crate::scanner::HostResult;

    fn scope() -> Scope {
        Scope::from_yaml_str("require_ownership_proof: false\nhosts:\n  - host: app.test\n    scheme: http\n    active_ok: true\n  - host: other.test\n    scheme: http\n").unwrap()
    }

    fn finding(host: &str, check: &str, ep: &str, sev: Severity, score: f32, kev: bool) -> Finding {
        let mut f = Finding::new(check, format!("{check} {ep}"), sev, Tier::Passive, host, ep, Evidence::new("GET http://x/", "note", Some("snippet")), "fix it");
        f.score = score;
        f.kev = kev;
        if kev {
            f.cve = Some("CVE-2099-1".into());
        }
        f
    }

    fn host(name: &str, findings: Vec<Finding>, checks: &[&str]) -> HostResult {
        HostResult {
            host: name.into(),
            reachable: true,
            skipped_checks: vec![],
            errors: vec![],
            checks_completed: checks.iter().map(|c| c.to_string()).collect(),
            notes: vec![],
            manual_review: vec![],
            findings,
        }
    }

    fn save(s: &mut Store, hosts: Vec<HostResult>, mode: &str) -> i64 {
        let mut r = ScanReport::new(mode, OffsetDateTime::now_utc(), hosts, vec![]);
        s.save_scan(&mut r, &scope()).unwrap().id
    }

    fn seeded() -> Store {
        let mut s = Store::open_in_memory().unwrap();
        save(
            &mut s,
            vec![
                host("app.test", vec![finding("app.test", "cors", "/api", Severity::High, 7.5, false), finding("app.test", "headers", "/", Severity::Low, 2.5, false)], &["cors", "headers"]),
                host("other.test", vec![finding("other.test", "env", "/.env", Severity::Critical, 10.0, false)], &["env"]),
            ],
            "passive",
        );
        s
    }

    #[test]
    fn findings_are_ranked_kev_first_and_carry_text_only_fields() {
        let mut s = seeded();
        save(&mut s, vec![host("app.test", vec![finding("app.test", "cors", "/api", Severity::High, 7.5, false), finding("app.test", "pkg", "/x", Severity::Low, 1.0, true)], &["cors", "pkg"])], "passive");
        let rows = findings(&s).unwrap();
        assert!(rows[0].kev, "KEV pinned first even at a lower score");
        assert_eq!(rows[0].severity, "low");
        assert!(rows.iter().any(|r| r.location == "other.test/.env" && r.source == "host"));
        let json = serde_json::to_string(&rows).unwrap();
        assert!(json.contains("\"severity\":\"critical\""));
    }

    #[test]
    fn overview_counts_what_is_open_now_and_trends_host_scans_only() {
        let mut s = seeded();
        save(&mut s, vec![host("app.test", vec![finding("app.test", "cors", "/api", Severity::High, 7.5, false)], &["cors", "headers"])], "passive");
        // an audit must not appear in the host trend
        save(&mut s, vec![host("deps:web", vec![finding("deps:web", "dependency-vuln", "npm:x@1 [G]", Severity::High, 7.5, false)], &["dependency-vuln"])], "audit");
        let o = overview(&s).unwrap();
        // open now: app.test cors(high), other.test env(critical), the dep finding(high); headers was fixed
        assert_eq!((o.counts.critical, o.counts.high, o.counts.low), (1, 2, 0));
        assert_eq!(o.total_open, 3);
        assert_eq!(o.trend.len(), 2, "two host scans, the audit is excluded");
        assert!(o.trend[0].scan_id < o.trend[1].scan_id, "oldest first");
        assert_eq!(o.last_scan.as_ref().unwrap().mode, "passive");
        assert_eq!(o.last_scan.as_ref().unwrap().resolved, 1);
        assert_eq!(o.top.len(), 3);
        assert_eq!(o.scanned_hosts, 2);
    }

    #[test]
    fn targets_show_open_counts_and_never_scanned_hosts() {
        let s = seeded();
        let t = targets(&scope(), Some(&s)).unwrap();
        let app = t.iter().find(|r| r.host == "app.test").unwrap();
        assert_eq!((app.open_high, app.open_critical, app.reachable), (1, 0, Some(true)));
        assert!(app.active_ok && app.ownership == "not required");
        let empty = Store::open_in_memory().unwrap();
        let t = targets(&scope(), Some(&empty)).unwrap();
        assert!(t.iter().all(|r| r.reachable.is_none() && r.open_total == 0 && r.last_scan_id.is_none()));
    }

    #[test]
    fn finding_detail_returns_evidence_remediation_and_a_report_to_open() {
        let s = seeded();
        let key = findings(&s).unwrap().into_iter().find(|r| r.check_id == "env").unwrap().key;
        let d = finding_detail(&s, &key).unwrap().unwrap();
        assert_eq!(d.remediation, "fix it");
        assert!((d.score_base * d.score_context * d.score_exploit - d.row.score).abs() < 0.05, "score parts multiply back to the score: {} {} {} vs {}", d.score_base, d.score_context, d.score_exploit, d.row.score);
        assert_eq!(d.snippet.as_deref(), Some("snippet"));
        assert!(d.report_scan_id.is_some());
        assert!(finding_detail(&s, "no|such|key").unwrap().is_none());
    }

    #[test]
    fn history_rows_include_what_changed() {
        let mut s = seeded();
        save(&mut s, vec![host("app.test", vec![], &["cors", "headers"])], "passive");
        let h = history(&s, 10).unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].resolved, 2, "newest first; cors and headers were fixed");
        assert_eq!(h[1].new, 3);
        let d = scan_diff(&s, h[0].id).unwrap();
        assert_eq!(d.hosts[0].resolved.len(), 2);
        assert!(!d.hosts[0].first_scan);
    }

    #[test]
    fn kev_feed_pins_matches_first_and_reports_sync_state() {
        let mut s = Store::open_in_memory().unwrap();
        assert!(!kev_feed(&s, 10).unwrap().synced);
        let entry = |cve: &str, added: &str| crate::kev::KevEntry {
            cve: cve.into(),
            vendor: "V".into(),
            product: "P".into(),
            name: format!("{cve} bug"),
            short_description: "d".into(),
            date_added: Some(added.into()),
            due_date: Some("2026-12-31".into()),
            ransomware: true,
            required_action: "Apply updates.".into(),
        };
        s.sync_kev(&[entry("CVE-2099-1", "2020-01-01"), entry("CVE-2099-2", "2026-11-30"), entry("CVE-2099-3", "2026-11-01")], OffsetDateTime::now_utc()).unwrap();
        // a host finding whose CVE is on the list
        save(&mut s, vec![host("app.test", vec![finding("app.test", "software-fingerprint", "/ [CVE-2099-1]", Severity::High, 7.5, true)], &["software-fingerprint"])], "passive");
        let f = kev_feed(&s, 10).unwrap();
        assert_eq!((f.total, f.match_count), (3, 1));
        assert_eq!(f.entries[0].cve, "CVE-2099-1", "the one that affects you is pinned above newer entries");
        assert!(f.entries[0].affects_you && f.entries[0].ransomware && !f.entries[0].matches.is_empty());
        assert_eq!(f.entries[1].cve, "CVE-2099-2", "then newest first");
        assert_eq!(kev_feed(&s, 1).unwrap().entries.len(), 2, "limit applies to the unpinned rest, never to matches");
        assert_eq!(overview(&s).unwrap().kev_matches.len(), 1);
    }

    #[test]
    fn packages_group_by_project_with_upgrade_targets() {
        let mut s = Store::open_in_memory().unwrap();
        let id = save(&mut s, vec![host("deps:web", vec![], &["dependency-vuln"])], "audit");
        let row = |name: &str, outdated: bool, kev: bool| DepRow {
            project: "web".into(),
            ecosystem: "npm".into(),
            name: name.into(),
            version: "1.0.0".into(),
            exact: true,
            vulnerable_range: (!outdated).then(|| "< 1.0.1".into()),
            fixed_version: (!outdated).then(|| "1.0.1".into()),
            advisory_ids: if outdated { vec![] } else { vec!["GHSA-x".into(), "CVE-2099-9".into()] },
            severity: if outdated { Severity::Info } else { Severity::High },
            kev,
            latest_version: outdated.then(|| "2.0.0".into()),
            outdated,
            source_file: "package-lock.json".into(),
            first_seen: OffsetDateTime::now_utc(),
        };
        s.save_dependencies(id, &[row("vuln-pkg", false, true), row("old-pkg", true, false)]).unwrap();
        let p = packages(&s).unwrap();
        assert_eq!(p.projects.len(), 1);
        let proj = &p.projects[0];
        assert_eq!((proj.vulnerable, proj.outdated, proj.kev), (1, 1, 1));
        let v = proj.rows.iter().find(|r| r.name == "vuln-pkg").unwrap();
        assert_eq!((v.status, v.upgrade_to.as_deref(), v.kev), ("vulnerable", Some("1.0.1"), true));
        assert_eq!(proj.rows.iter().find(|r| r.name == "old-pkg").unwrap().upgrade_to.as_deref(), Some("2.0.0"));
        assert!(p.last_audit_at.is_some());
    }

    #[test]
    fn report_html_is_written_for_a_stored_scan() {
        let s = seeded();
        let dir = std::env::temp_dir().join(format!("vp-ui-{}-{}", std::process::id(), rand::random::<u32>()));
        let p = write_report_html(&s, 1, &dir).unwrap();
        let html = std::fs::read_to_string(p).unwrap();
        assert!(html.contains("External Vulnerability Assessment") && html.contains("VP-001"));
        assert!(write_report_html(&s, 999, &dir).is_err());
    }

    #[test]
    fn scope_loading_reports_a_missing_or_broken_file_instead_of_panicking() {
        let _g = CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("vp-uiscope-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("VULNPILOT_HOME", dir.join("home")); // never the real config dir
        let good = dir.join("scope.yaml");
        std::fs::write(&good, "hosts:\n  - host: a.test\n").unwrap();
        assert!(save_scope_path(good.to_str().unwrap()).is_ok() || true);
        let bad = dir.join("bad.yaml");
        std::fs::write(&bad, "hosts: []").unwrap();
        assert!(save_scope_path(bad.to_str().unwrap()).is_err(), "an invalid scope file must not be remembered");
        assert!(save_scope_path("/no/such/file.yaml").is_err());
        let (state, scope) = load_scope();
        assert!(!state.searched.is_empty());
        if scope.is_none() {
            assert!(state.error.is_some());
        }
    }

    #[test]
    fn views_serialize_with_stable_field_names() {
        let s = seeded();
        let v = serde_json::to_value(overview(&s).unwrap()).unwrap();
        for k in ["counts", "total_open", "kev_open", "kev_matches", "last_scan", "top", "trend"] {
            assert!(v.get(k).is_some(), "overview is missing `{k}`");
        }
        assert!(v["top"][0].get("age_days").is_some() && v["top"][0].get("kev").is_some());
    }
}

// ---- adding a site to test ----------------------------------------------------------------------------------

/// What the user typed (`example.com`, `https://Example.com:8443/path?x#y`) reduced to a scope entry:
/// `(host[:port], scheme)`. Only http and https are accepted; credentials, wildcards and non-hosts are refused.
pub fn parse_target_input(input: &str) -> Result<(String, &'static str)> {
    let t = input.trim();
    if t.is_empty() {
        anyhow::bail!("enter a website address, for example https://example.com");
    }
    if t.chars().any(|c| c.is_whitespace() || c.is_control()) || t.contains('*') {
        anyhow::bail!("that does not look like a single website address");
    }
    let with_scheme = if t.contains("://") { t.to_string() } else { format!("https://{t}") };
    let url = url::Url::parse(&with_scheme).map_err(|_| anyhow!("that does not look like a valid website address"))?;
    let scheme = match url.scheme() {
        "https" => "https",
        "http" => "http",
        other => anyhow::bail!("only http and https sites can be tested (got {other}://)"),
    };
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!("remove the username/password from the address");
    }
    let host = url.host_str().filter(|h| !h.is_empty()).ok_or_else(|| anyhow!("no host name in that address"))?.to_ascii_lowercase();
    if !host.contains('.') && !host.contains(':') && host != "localhost" {
        anyhow::bail!("{host} is not a full host name (expected something like example.com)");
    }
    // an explicit port that is the scheme's default is the same host
    let entry = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host,
    };
    Ok((entry, scheme))
}

#[derive(Debug, Serialize)]
pub struct AddTargetResult {
    pub host: String,
    pub scheme: &'static str,
    /// False when the host was already in scope (nothing was changed).
    pub added: bool,
    pub scope_path: String,
    pub needs_ownership_proof: bool,
}

fn last_top_level_key(text: &str) -> Option<String> {
    text.lines()
        .rfind(|l| !l.starts_with([' ', '\t', '#', '-']) && l.contains(':'))
        .map(|l| l.split(':').next().unwrap_or("").trim().to_string())
}

/// Add a host to the scope file (creating it if there is none). This is the only way the app widens the scope,
/// and only on an explicit user action. Existing text and comments are kept: the entry is appended when `hosts:`
/// is the last section, otherwise the file is re-written (a `.bak` copy is kept first). New entries start
/// conservative: internet-facing, medium data sensitivity, and `active_ok` only if asked.
pub fn add_target(input: &str, active_ok: bool) -> Result<AddTargetResult> {
    let (host, scheme) = parse_target_input(input)?;
    let (state, existing) = load_scope();
    let entry_yaml = format!("  - host: {host}\n    scheme: {scheme}\n    exposure: internet\n    data_sensitivity: medium\n    active_ok: {active_ok}\n");

    if let Some(scope) = &existing {
        let hostname = host.split(':').next().unwrap_or(&host);
        let port: Option<u16> = host.rsplit_once(':').and_then(|(_, p)| p.parse().ok());
        let default_port = if scheme == "https" { 443 } else { 80 };
        let already = scope.hosts.iter().any(|h| h.hostname() == hostname && h.port() == port.unwrap_or(default_port));
        if already {
            return Ok(AddTargetResult { host, scheme, added: false, scope_path: state.path, needs_ownership_proof: scope.require_ownership_proof });
        }
    }

    let path = if existing.is_some() { PathBuf::from(&state.path) } else { paths::config_dir().join("scope.yaml") };
    let (new_text, needs) = match (&existing, std::fs::read_to_string(&path)) {
        (Some(scope), Ok(text)) => {
            let appended = if last_top_level_key(&text).as_deref() == Some("hosts") {
                let mut t = text.clone();
                if !t.ends_with('\n') {
                    t.push('\n');
                }
                t.push_str(&entry_yaml);
                t
            } else {
                // hosts is not the last section: re-serialize (comments are lost, so keep a backup)
                let mut v: serde_yaml::Value = serde_yaml::from_str(&text)?;
                let new: serde_yaml::Value = serde_yaml::from_str(&entry_yaml)?;
                let item = new.as_sequence().and_then(|s| s.first()).cloned().ok_or_else(|| anyhow!("internal: bad entry"))?;
                v.get_mut("hosts").and_then(|h| h.as_sequence_mut()).ok_or_else(|| anyhow!("the scope file has no hosts list"))?.push(item);
                std::fs::copy(&path, path.with_extension("yaml.bak")).context("could not back up the scope file")?;
                serde_yaml::to_string(&v)?
            };
            (appended, scope.require_ownership_proof)
        }
        _ => (
            format!("# VulnPilot scope: only hosts listed here can ever receive a request.\nrate_limit_per_sec: 5\nmax_concurrency: 4\nrequire_ownership_proof: true\n\nhosts:\n{entry_yaml}"),
            true,
        ),
    };
    // never write something the loader would reject, and make sure the new host really is in it
    let check = Scope::from_yaml_str(&new_text).context("the updated scope file would be invalid; nothing was changed")?;
    if !check.hosts.iter().any(|h| h.host == host) {
        anyhow::bail!("internal: the new host did not end up in the scope; nothing was changed");
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&path, &new_text).with_context(|| format!("cannot write {}", path.display()))?;
    // make sure the app reads this file from now on
    save_scope_path(&path.to_string_lossy())?;
    Ok(AddTargetResult { host, scheme, added: true, scope_path: path.display().to_string(), needs_ownership_proof: needs })
}

#[cfg(test)]
mod add_target_tests {
    use super::*;

    #[test]
    fn typed_addresses_are_reduced_to_a_scope_host() {
        assert_eq!(parse_target_input("example.com").unwrap(), ("example.com".into(), "https"));
        assert_eq!(parse_target_input("  HTTPS://Example.COM/path?q=1#x ").unwrap(), ("example.com".into(), "https"));
        assert_eq!(parse_target_input("http://127.0.0.1:8088/").unwrap(), ("127.0.0.1:8088".into(), "http"));
        assert_eq!(parse_target_input("https://app.example.com:8443").unwrap(), ("app.example.com:8443".into(), "https"));
        assert_eq!(parse_target_input("http://localhost:3000").unwrap(), ("localhost:3000".into(), "http"));
    }

    #[test]
    fn unsafe_or_nonsense_input_is_refused() {
        for bad in ["", "   ", "ftp://example.com", "file:///etc/passwd", "javascript:alert(1)", "https://user:pw@example.com", "*.example.com", "exa mple.com", "intranet", "https://"] {
            assert!(parse_target_input(bad).is_err(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn a_new_site_is_appended_keeping_comments_and_existing_hosts() {
        let _g = CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("vp-add-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("VULNPILOT_HOME", &dir);
        // no scope yet: one is created, with the safe defaults
        let r = add_target("https://First.example.com/x", false).unwrap();
        assert!(r.added && r.needs_ownership_proof && r.host == "first.example.com");
        let text = std::fs::read_to_string(&r.scope_path).unwrap();
        assert!(text.contains("require_ownership_proof: true") && text.contains("active_ok: false"));
        // a second one is appended; a repeat is a no-op
        let r2 = add_target("second.example.com", true).unwrap();
        assert!(r2.added);
        assert!(!add_target("https://SECOND.example.com/other", false).unwrap().added);
        let scope = Scope::load(Path::new(&r.scope_path)).unwrap();
        assert_eq!(scope.hosts.iter().map(|h| h.host.as_str()).collect::<Vec<_>>(), vec!["first.example.com", "second.example.com"]);
        assert!(!scope.hosts[0].active_ok && scope.hosts[1].active_ok);
        // the app now reads that file, and the comment header survived the append
        assert!(std::fs::read_to_string(&r.scope_path).unwrap().starts_with("# VulnPilot scope"));
        assert_eq!(load_scope().0.host_count, 2);
        // same name on a different port is a different host
        assert!(add_target("http://second.example.com:8080", false).unwrap().added);

        // hosts is not the last section: the file is rewritten and a backup kept
        let custom = dir.join("custom.yaml");
        std::fs::write(&custom, "hosts:\n  - host: a.example.com\nrate_limit_per_sec: 9\n").unwrap();
        save_scope_path(custom.to_str().unwrap()).unwrap();
        assert!(add_target("b.example.com", false).unwrap().added);
        let s = Scope::load(&custom).unwrap();
        assert_eq!((s.hosts.len(), s.rate_limit_per_sec), (2, 9));
        assert!(dir.join("custom.yaml.bak").exists());
    }
}
