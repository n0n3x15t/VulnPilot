//! The whole scan, once: ownership gate, per-host checks, Nuclei, scoring, history and diff.
//! The CLI and the desktop app both call [`run_scan`], so they behave identically; only presentation differs.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};

use crate::client::{ClientOptions, ScopedClient};
use crate::dep_audit::{self, AuditOptions, ProjectInput};
use crate::deps;
use crate::feeds::{FeedClient, FeedConfig};
use crate::diff::ScanDiff;
use crate::nuclei::{self, NucleiOptions, NucleiTier};
use crate::ownership::{self, TokenStore};
use crate::report::{ScanReport, Skipped};
use crate::scanner::{now, HostResult, Progress, ScanEvent, Scanner};
use crate::scope::{HostEntry, Scope};
use crate::scoring;
use crate::store::Store;
use crate::threat::ThreatData;

pub struct ScanRequest {
    pub scope: Scope,
    /// Hosts to scan, as written in scope.yaml. Empty means every host in scope.
    pub hosts: Vec<String>,
    pub active: bool,
    /// `None` disables Nuclei.
    pub nuclei: Option<NucleiOptions>,
    pub db_path: PathBuf,
    pub audit_log: PathBuf,
    pub threat_path: PathBuf,
    pub token_path: PathBuf,
    pub system_proxy: bool,
    pub stop: Arc<AtomicBool>,
}

pub struct ScanOutcome {
    pub report: ScanReport,
    pub diff: Option<ScanDiff>,
    pub scan_id: Option<i64>,
    /// Set when history could not be written (the scan result itself is still returned).
    pub history_error: Option<String>,
    /// Not everything requested was checked: a host was skipped or unreachable, the scan was stopped, or Nuclei failed.
    pub incomplete: bool,
    pub stopped: bool,
}

fn emit(p: &Option<Progress>, e: ScanEvent) {
    if let Some(p) = p {
        p(e);
    }
}

/// Pick the hosts to scan. Anything named must already be in scope.
pub fn select_hosts(scope: &Scope, names: &[String]) -> Result<Vec<HostEntry>> {
    if names.is_empty() {
        return Ok(scope.hosts.clone());
    }
    names
        .iter()
        .map(|h| scope.find_host(h).cloned().with_context(|| format!("{h} is not in the scope file: refusing to scan it")))
        .collect()
}

pub async fn run_scan(req: ScanRequest, progress: Option<Progress>) -> Result<ScanOutcome> {
    let targets = select_hosts(&req.scope, &req.hosts)?;

    // Ownership gate: fail closed.
    let mut skipped: Vec<Skipped> = Vec::new();
    let mut runnable: Vec<HostEntry> = Vec::new();
    // one resolver for the whole run: the system resolver, or DNS-over-HTTPS through Tor when Tor mode is on
    let resolver = crate::tor::resolver().context("cannot start the DNS resolver")?;
    // Tor exit nodes cannot reach local/private addresses: say so instead of failing every request
    let targets: Vec<HostEntry> = targets
        .into_iter()
        .filter(|t| match crate::tor::is_on().then(|| crate::tor::unreachable_reason(t.hostname())).flatten() {
            Some(reason) => {
                skipped.push(Skipped { host: t.host.clone(), reason });
                false
            }
            None => true,
        })
        .collect();
    if req.scope.require_ownership_proof {
        let tokens = TokenStore::load(&req.token_path)?;
        for t in targets {
            let Some(token) = tokens.get(t.hostname()).map(str::to_string) else {
                skipped.push(Skipped { host: t.host.clone(), reason: format!("no ownership token yet. Run: vulnpilot-cli verify {}", t.hostname()) });
                continue;
            };
            match ownership::verify_host(resolver.as_ref(), t.hostname(), &token).await {
                v if v.is_verified() => runnable.push(t),
                other => skipped.push(Skipped { host: t.host.clone(), reason: format!("ownership not proven ({other:?}). Run: vulnpilot-cli verify {}", t.hostname()) }),
            }
        }
    } else {
        runnable = targets;
    }
    for s in &skipped {
        emit(&progress, ScanEvent::Skipped { host: s.host.clone(), reason: s.reason.clone() });
    }

    // History store, also the home of the KEV/EPSS data `sync` fetched. A problem here never blocks the scan.
    let mut history_error: Option<String> = None;
    let mut store = match Store::open(&req.db_path) {
        Ok(s) => Some(s),
        Err(e) => {
            history_error = Some(format!("history database unavailable ({e:#}); scanning without history or the KEV/EPSS data from `sync`"));
            None
        }
    };
    let mut threat_data = ThreatData::load(&req.threat_path)?.with_seed();
    if let Some(s) = &store {
        if let Ok(t) = s.threat_data() {
            threat_data = threat_data.merge(t);
        }
    }
    let threat = Arc::new(threat_data);

    let scope = req.scope.clone();
    let client = ScopedClient::new(
        req.scope.clone(),
        ClientOptions {
            audit_log: Some(req.audit_log.clone()),
            stop: req.stop.clone(),
            active_enabled: req.active,
            system_proxy: req.system_proxy,
            observer: progress.clone().map(|p| -> crate::client::RequestObserver {
                Arc::new(move |n: &crate::client::RequestNote| {
                    p(ScanEvent::Request { method: n.method.clone(), host: n.host.clone(), path: n.path.clone(), check: n.check.clone(), outcome: n.outcome.clone() })
                })
            }),
            ..Default::default()
        },
    )?;
    let mut scanner = Scanner::new(client.clone(), req.active).with_dns(resolver.clone()).with_threat(threat.clone());
    if let Some(p) = &progress {
        scanner = scanner.with_progress(p.clone());
    }

    emit(&progress, ScanEvent::Started { hosts: runnable.iter().map(|h| h.host.clone()).collect(), active: req.active });
    let started = now();
    let mut results: Vec<HostResult> = Vec::new();
    for h in &runnable {
        results.push(scanner.scan_host(h).await);
        if req.stop.load(Ordering::Relaxed) {
            break;
        }
    }

    let mut nuclei_failed = false;
    if let Some(nopts) = &req.nuclei {
        nuclei_failed = run_nuclei(&client, &runnable, &mut results, nopts, req.active, &threat, &progress, &req.stop).await;
    }

    let mode = if req.active { "active" } else { "passive" };
    let note = scoring::score_hosts(&scope, &threat, &mut results);
    let mut report = ScanReport::new(mode, started, results, skipped).with_scoring_note(note);

    let (mut diff, mut scan_id) = (None, None);
    if !report.hosts.is_empty() {
        if let Some(s) = store.as_mut() {
            match s.save_scan(&mut report, &scope) {
                Ok(saved) => {
                    emit(&progress, ScanEvent::Saved { scan_id: saved.id });
                    scan_id = Some(saved.id);
                    diff = Some(saved.diff);
                }
                Err(e) => history_error = Some(format!("could not record scan history: {e:#}")),
            }
        }
    }

    let stopped = req.stop.load(Ordering::Relaxed);
    emit(
        &progress,
        ScanEvent::Finished {
            findings: report.findings().count(),
            critical: report.count(crate::model::Severity::Critical),
            high: report.count(crate::model::Severity::High),
            stopped,
        },
    );
    let incomplete = !report.skipped.is_empty() || report.hosts.is_empty() || report.hosts.iter().any(|h| !h.reachable) || stopped || nuclei_failed;
    Ok(ScanOutcome { report, diff, scan_id, history_error, incomplete, stopped })
}

/// Run Nuclei's safe tier on every reachable host, and its active tier on those that opted in (with `--active`).
/// Returns true if a run that should have worked failed.
#[allow(clippy::too_many_arguments)]
async fn run_nuclei(client: &ScopedClient, hosts: &[HostEntry], results: &mut [HostResult], nopts: &NucleiOptions, active: bool, threat: &ThreatData, progress: &Option<Progress>, stop: &Arc<AtomicBool>) -> bool {
    let reachable: Vec<HostEntry> = hosts.iter().filter(|h| results.iter().any(|r| r.host == h.host && r.reachable)).cloned().collect();
    if reachable.is_empty() || stop.load(Ordering::Relaxed) {
        return false;
    }
    if let Err(why) = nuclei::availability(nopts) {
        for r in results.iter_mut().filter(|r| r.reachable) {
            r.skipped_checks.push(format!("nuclei ({why})"));
        }
        emit(progress, ScanEvent::NucleiSkipped { reason: why });
        return false;
    }

    let mut failed = false;
    let mut tiers = vec![(NucleiTier::Safe, reachable.clone())];
    if active {
        let ok: Vec<HostEntry> = reachable.iter().filter(|h| h.active_ok).cloned().collect();
        if !ok.is_empty() {
            tiers.push((NucleiTier::Active, ok));
        }
    }
    for (tier, hs) in tiers {
        let label = if tier == NucleiTier::Safe { "safe" } else { "active" };
        emit(progress, ScanEvent::NucleiStarted { tier: label.into(), targets: hs.len() });
        match nuclei::run_tier(client, &hs, tier, nopts, threat).await {
            Ok(run) => {
                emit(progress, ScanEvent::NucleiFinished { tier: label.into(), findings: run.findings.len(), requests: run.requests, blocked: run.blocked, completed: run.completed });
                for h in &hs {
                    let Some(r) = results.iter_mut().find(|r| r.host == h.host) else { continue };
                    r.findings.extend(run.findings.iter().filter(|(host, _)| host == &h.host).map(|(_, f)| f.clone()));
                    r.notes.push(format!(
                        "nuclei ({label}): {} request(s) sent through the scope proxy, {} blocked by policy",
                        run.requests, run.blocked
                    ));
                    if run.completed {
                        r.checks_completed.push(tier.check_id().to_string());
                    } else {
                        r.errors.extend(run.errors.iter().map(|e| format!("{}: {e}", tier.check_id())));
                    }
                }
                failed |= !run.completed;
            }
            Err(e) => {
                failed = true;
                for h in &hs {
                    if let Some(r) = results.iter_mut().find(|r| r.host == h.host) {
                        r.errors.push(format!("{}: {e:#}", tier.check_id()));
                    }
                }
            }
        }
    }
    failed
}

/// Convenience for callers that only want the hosts' names.
pub fn host_names(scope: &Scope) -> Vec<String> {
    scope.hosts.iter().map(|h| h.host.clone()).collect()
}


// ---- dependency audit (shared by the CLI and the desktop app) ---------------------------------------

pub struct AuditRequest {
    pub paths: Vec<PathBuf>,
    pub db_path: PathBuf,
    /// Feed traffic is audit-logged here too.
    pub audit_log: PathBuf,
    pub offline: bool,
    pub refresh: bool,
    pub check_outdated: bool,
    pub cache_ttl_secs: i64,
}

pub struct AuditResult {
    pub report: ScanReport,
    pub diff: ScanDiff,
    pub scan_id: i64,
    pub unchecked: usize,
    pub notes: Vec<String>,
}

/// Project label from a path: its directory name, made unique if two paths share one.
pub fn project_labels(paths: &[PathBuf]) -> Vec<String> {
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    paths
        .iter()
        .map(|p| {
            let base = p.canonicalize().ok().and_then(|c| c.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_else(|| "project".into());
            let n = seen.entry(base.clone()).or_insert(0);
            *n += 1;
            if *n == 1 { base } else { format!("{base}-{n}") }
        })
        .collect()
}

pub async fn run_audit(req: AuditRequest, config_dir: &std::path::Path, mut on_project: impl FnMut(&str, usize, usize)) -> Result<AuditResult> {
    if req.paths.is_empty() {
        anyhow::bail!("no project to audit");
    }
    let mut store = Store::open(&req.db_path).with_context(|| format!("cannot open the history database {}", req.db_path.display()))?;
    let threat = ThreatData::default().merge(store.threat_data()?).merge(ThreatData::load(&config_dir.join("threat-data.json"))?);

    let labels = project_labels(&req.paths);
    let mut projects = Vec::new();
    for (dir, label) in req.paths.iter().zip(&labels) {
        let found = deps::discover(dir).with_context(|| format!("cannot audit {}", dir.display()))?;
        on_project(label, found.packages.len(), found.files.len());
        projects.push(ProjectInput { label: label.clone(), found });
    }
    let feeds = FeedClient::new(FeedConfig { audit_log: Some(req.audit_log.clone()), ..FeedConfig::default() })?;
    let opts = AuditOptions { offline: req.offline, refresh: req.refresh, check_outdated: req.check_outdated, cache_ttl_secs: req.cache_ttl_secs };
    let mut outcome = dep_audit::run_audit(&mut store, &feeds, projects, &threat, &opts).await?;
    outcome.report.scoring_note = scoring::score_hosts_with(None, &threat, &mut outcome.report.hosts);
    let saved = dep_audit::save_audit(&mut store, &mut outcome)?;
    Ok(AuditResult { report: outcome.report, diff: saved.diff, scan_id: saved.id, unchecked: outcome.unchecked, notes: outcome.notes })
}

// ---- recon (read-only information gathering; same gates as a scan) ------------------------------------

pub struct ReconRequest {
    pub scope: Scope,
    /// As written in scope.yaml.
    pub host: String,
    pub tools: Vec<crate::recon::Tool>,
    pub audit_log: PathBuf,
    pub token_path: PathBuf,
    pub system_proxy: bool,
    pub stop: Arc<AtomicBool>,
    /// Where the third-party-script baseline is kept (so a new recon can flag new scripts). `None` disables
    /// the watch (used in tests so recon stays side-effect-free there).
    pub script_baseline: Option<PathBuf>,
    /// Test hook: a resolver to use instead of the system one (for both the ownership gate and DNS recon).
    pub resolver: Option<Arc<dyn crate::dns::Dns>>,
}

/// Same gates as `run_scan`: the host must be in scope and (when required) its ownership proven.
pub async fn run_recon(req: ReconRequest) -> Result<crate::recon::ReconReport> {
    let entry = req.scope.find_host(&req.host).cloned().with_context(|| format!("{} is not in the scope file: refusing to touch it", req.host))?;
    let resolver: Arc<dyn crate::dns::Dns> = match req.resolver.clone() {
        Some(r) => r,
        None => crate::tor::resolver().context("cannot start the DNS resolver")?,
    };
    if crate::tor::is_on() {
        if let Some(reason) = crate::tor::unreachable_reason(entry.hostname()) {
            anyhow::bail!("{reason}");
        }
    }
    if req.scope.require_ownership_proof {
        let tokens = TokenStore::load(&req.token_path)?;
        let Some(token) = tokens.get(entry.hostname()).map(str::to_string) else {
            anyhow::bail!("no ownership token yet. Run: vulnpilot-cli verify {}", entry.hostname());
        };
        let v = ownership::verify_host(resolver.as_ref(), entry.hostname(), &token).await;
        if !v.is_verified() {
            anyhow::bail!("ownership not proven ({v:?}). Run: vulnpilot-cli verify {}", entry.hostname());
        }
    }
    let client = ScopedClient::new(
        req.scope.clone(),
        ClientOptions { audit_log: Some(req.audit_log.clone()), stop: req.stop.clone(), system_proxy: req.system_proxy, ..Default::default() },
    )?;
    let dns = crate::dns::ScopedDns::new(resolver, client.clone());
    let mut report = crate::recon::run(&client, Some(&dns), &entry, &req.tools).await;

    // Third-party script watch: compare this run's page scripts against the stored baseline, flag new/changed
    // third-party scripts, then update the baseline. Only when a baseline path is configured and page ran.
    if let (Some(path), Some(page)) = (&req.script_baseline, &report.page) {
        use crate::scriptwatch::{Baseline, ScriptRef};
        let current: Vec<ScriptRef> = page.scripts.iter().map(ScriptRef::from).collect();
        let mut baseline = Baseline::load(path);
        let changes = crate::scriptwatch::diff(baseline.get(entry.hostname()).map(Vec::as_slice), &current);
        report.findings.extend(crate::scriptwatch::findings(entry.hostname(), &changes));
        report.script_changes = changes;
        baseline.set(entry.hostname(), current);
        if let Err(e) = baseline.save(path) {
            report.findings.push(crate::model::Finding::new(
                "script-watch", "Could not update the script baseline", crate::model::Severity::Info, crate::model::Tier::Passive,
                entry.hostname(), "/", crate::model::Evidence::new("local", format!("writing {}: {e}", path.display()), None), "Check the config directory is writable.",
            ));
        }
    }
    Ok(report)
}

/// After a recon that included the stack tool: attach CVEs from local threat data, compare with the previous
/// run, and store the result so the Stack screen and `stack show` can read it. Failure to save is noted, not fatal.
pub fn finish_recon(report: &mut crate::recon::ReconReport, config_dir: &std::path::Path, db_path: &std::path::Path) {
    let Some(st) = report.stack.as_mut() else { return };
    let mut threat = ThreatData::default().with_seed();
    if let Ok(store) = Store::open(db_path) {
        if let Ok(t) = store.threat_data() {
            threat = threat.merge(t);
        }
    }
    if let Ok(t) = ThreatData::load(&config_dir.join("threat-data.json")) {
        threat = threat.merge(t);
    }
    if let Err(e) = crate::stack::finish(st, config_dir, &threat) {
        st.notes.push(format!("could not save the stack history: {e}"));
    }
}

// ---- crawl: mirror an in-scope site, then audit the packages it ships --------------------------------------

pub struct CrawlRequest {
    pub scope: Scope,
    pub host: String,
    pub options: crate::crawl::CrawlOptions,
    pub audit_log: PathBuf,
    pub token_path: PathBuf,
    pub stop: Arc<AtomicBool>,
    pub resolver: Option<Arc<dyn crate::dns::Dns>>,
    /// Look the packages up in OSV and save the audit (needs the network feeds). `None`: crawl only.
    pub audit: Option<CrawlAudit>,
}

pub struct CrawlAudit {
    pub db_path: PathBuf,
    pub config_dir: PathBuf,
    pub offline: bool,
}

#[derive(serde::Serialize)]
pub struct CrawlOutcome {
    pub report: crate::crawl::CrawlReport,
    /// Scan id of the saved package audit, when one ran.
    pub audit_scan_id: Option<i64>,
    pub vulnerable: usize,
    pub kev: usize,
    pub audit_notes: Vec<String>,
}

/// Same gates as a scan: in scope, ownership proven, rate limited, audit logged. The crawl itself stays on the host.
pub async fn run_crawl(req: CrawlRequest) -> Result<CrawlOutcome> {
    let entry = req.scope.find_host(&req.host).cloned().with_context(|| format!("{} is not in the scope file: refusing to touch it", req.host))?;
    let resolver: Arc<dyn crate::dns::Dns> = match req.resolver.clone() {
        Some(r) => r,
        None => crate::tor::resolver().context("cannot start the DNS resolver")?,
    };
    if crate::tor::is_on() {
        if let Some(reason) = crate::tor::unreachable_reason(entry.hostname()) {
            anyhow::bail!("{reason}");
        }
    }
    if req.scope.require_ownership_proof {
        let tokens = TokenStore::load(&req.token_path)?;
        let Some(token) = tokens.get(entry.hostname()).map(str::to_string) else {
            anyhow::bail!("no ownership token yet. Run: vulnpilot-cli verify {}", entry.hostname());
        };
        let v = ownership::verify_host(resolver.as_ref(), entry.hostname(), &token).await;
        if !v.is_verified() {
            anyhow::bail!("ownership not proven ({v:?}). Run: vulnpilot-cli verify {}", entry.hostname());
        }
    }
    let client = ScopedClient::new(req.scope.clone(), ClientOptions { audit_log: Some(req.audit_log.clone()), stop: req.stop.clone(), ..Default::default() })?;
    let report = crate::crawl::crawl(&client, &entry, &req.options).await;
    let mut out = CrawlOutcome { report, audit_scan_id: None, vulnerable: 0, kev: 0, audit_notes: vec![] };

    let (Some(a), Some(mirror)) = (&req.audit, &req.options.mirror_dir) else { return Ok(out) };
    let manifests = crate::crawl::saved_manifests(mirror);
    let found = out.report.discovered(manifests);
    if found.packages.is_empty() {
        out.audit_notes.push("no packages with a version were found, so there is nothing to audit".into());
        return Ok(out);
    }
    let mut store = Store::open(&a.db_path).with_context(|| format!("cannot open the history database {}", a.db_path.display()))?;
    let threat = ThreatData::default().merge(store.threat_data()?).merge(ThreatData::load(&a.config_dir.join("threat-data.json"))?);
    let feeds = FeedClient::new(FeedConfig { audit_log: Some(req.audit_log.clone()), ..FeedConfig::default() })?;
    let opts = AuditOptions { offline: a.offline, refresh: false, check_outdated: false, cache_ttl_secs: 24 * 3600 };
    let label = format!("{} (web)", entry.host);
    let mut outcome = dep_audit::run_audit(&mut store, &feeds, vec![ProjectInput { label, found }], &threat, &opts).await?;
    outcome.report.scoring_note = scoring::score_hosts_with(None, &threat, &mut outcome.report.hosts);
    out.vulnerable = outcome.drafts.iter().filter(|d| !d.row.advisory_ids.is_empty()).count();
    out.kev = outcome.drafts.iter().filter(|d| d.row.kev).count();
    out.audit_notes = outcome.notes.clone();
    let saved = dep_audit::save_audit(&mut store, &mut outcome)?;
    out.audit_scan_id = Some(saved.id);
    Ok(out)
}

// ---- external tools (nmap, sqlmap, dalfox, …): the ownership gate is the hard requirement -----------------

pub struct ToolRequest {
    pub scope: Scope,
    pub host: String,
    pub tool: String,
    pub active: bool,
    pub audit_log: PathBuf,
    pub token_path: PathBuf,
    pub timeout: std::time::Duration,
    /// Test hook for the ownership resolver.
    pub resolver: Option<Arc<dyn crate::dns::Dns>>,
}

/// Run one external tool against one in-scope host. The gates (ownership proof, scope, active opt-in, Tor,
/// install) are enforced here and again inside [`crate::tools::run`]; ownership is the hard one and is proven
/// before an [`crate::tools::Authorized`] token is minted.
pub async fn run_tool(req: ToolRequest) -> Result<crate::tools::Outcome> {
    use crate::tools::{self, Authorized};
    let tool = tools::by_id(&req.tool).ok_or_else(|| anyhow::anyhow!("no such tool: {}", req.tool))?;
    let entry = req.scope.find_host(&req.host).cloned().with_context(|| format!("{} is not in the scope file: refusing to touch it", req.host))?;
    let tor_on = crate::tor::is_on();
    if tor_on {
        anyhow::bail!("{}", tools::Refusal::TorMode);
    }

    let auth = if req.scope.require_ownership_proof {
        let resolver: Arc<dyn crate::dns::Dns> = match req.resolver.clone() {
            Some(r) => r,
            None => crate::tor::resolver().context("cannot start the DNS resolver")?,
        };
        let tokens = TokenStore::load(&req.token_path)?;
        let Some(token) = tokens.get(entry.hostname()).map(str::to_string) else {
            anyhow::bail!("no ownership token yet. Run: vulnpilot-cli verify {}", entry.hostname());
        };
        let v = ownership::verify_host(resolver.as_ref(), entry.hostname(), &token).await;
        Authorized::proven(&v).ok_or_else(|| anyhow::anyhow!("ownership not proven ({v:?}). Run: vulnpilot-cli verify {}", entry.hostname()))?
    } else {
        Authorized::proof_not_required()
    };

    let opts = tools::RunOptions { rate_per_sec: req.scope.rate_limit_per_sec, audit_log: Some(req.audit_log.clone()), timeout: req.timeout, out_dir: Some(crate::paths::config_dir().join("screenshots")) };
    tools::run(tool, &req.scope, &req.host, req.active, tor_on, &opts, &auth).await.map_err(|r| anyhow::anyhow!("{r}"))
}
