//! Desktop shell. Every command here only marshals arguments and results: the logic (scope, scanning,
//! history, scoring, reports) lives in `vulnpilot-core`, where it is tested without a window.
//! Scan output is untrusted text; it crosses the IPC boundary as plain JSON strings and the front end
//! renders it escaped, never as HTML.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tauri::{AppHandle, Emitter, Manager, State};
use vulnpilot_core::feeds::{FeedClient, FeedConfig};
use vulnpilot_core::nuclei::NucleiOptions;
use vulnpilot_core::pipeline::{self, AuditRequest, ScanRequest};
use vulnpilot_core::scanner::{Progress, ScanEvent};
use vulnpilot_core::store::Store;
use vulnpilot_core::ui_api::{self, *};
use vulnpilot_core::{paths, sync};

type Res<T> = Result<T, String>;

fn e<E: std::fmt::Display>(err: E) -> String {
    format!("{err:#}")
}

#[derive(Default)]
struct Running {
    /// The stop flag of the scan in progress, if any.
    current: Mutex<Option<Arc<AtomicBool>>>,
}

fn store() -> Res<Store> {
    std::fs::create_dir_all(paths::config_dir()).map_err(e)?;
    Store::open(&paths::db_path()).map_err(e)
}

fn scope() -> Res<vulnpilot_core::scope::Scope> {
    load_scope().1.ok_or_else(|| load_scope().0.error.unwrap_or_else(|| "no scope file".into()))
}

// ---- read-only views ----------------------------------------------------------------------------

#[tauri::command]
fn scope_state() -> ScopeState {
    load_scope().0
}

#[tauri::command]
fn set_scope_path(path: String) -> Res<ScopeState> {
    save_scope_path(&path).map_err(e)?;
    Ok(load_scope().0)
}

/// Add a site to the scope file (explicit user action from the "add site" dialog).
#[tauri::command]
fn add_target(url: String, active_ok: bool) -> Res<AddTargetResult> {
    ui_api::add_target(&url, active_ok).map_err(e)
}

#[tauri::command]
fn get_overview() -> Res<Overview> {
    ui_api::overview(&store()?).map_err(e)
}

#[tauri::command]
fn get_targets() -> Res<Vec<TargetRow>> {
    let sc = scope()?;
    ui_api::targets(&sc, Some(&store()?)).map_err(e)
}

#[tauri::command]
fn get_findings() -> Res<Vec<FindingRow>> {
    ui_api::findings(&store()?).map_err(e)
}

#[tauri::command]
fn get_finding_detail(key: String) -> Res<Option<FindingDetail>> {
    ui_api::finding_detail(&store()?, &key).map_err(e)
}

#[tauri::command]
fn get_packages() -> Res<PackagesView> {
    ui_api::packages(&store()?).map_err(e)
}

#[tauri::command]
fn get_kev_feed() -> Res<KevFeed> {
    ui_api::kev_feed(&store()?, 200).map_err(e)
}

#[tauri::command]
fn get_history() -> Res<Vec<HistoryRow>> {
    ui_api::history(&store()?, 200).map_err(e)
}

#[tauri::command]
fn get_scan_diff(scan_id: i64) -> Res<DiffView> {
    ui_api::scan_diff(&store()?, scan_id).map_err(e)
}

// ---- reports ---------------------------------------------------------------------------------------

/// Render a stored scan to HTML in the reports folder and open it in the default browser.
#[tauri::command]
fn open_report(scan_id: i64) -> Res<String> {
    let path = ui_api::write_report_html(&store()?, scan_id, &paths::reports_dir()).map_err(e)?;
    open_with_os(&path)?;
    Ok(path.display().to_string())
}

fn open_with_os(path: &PathBuf) -> Res<()> {
    let opener = if cfg!(target_os = "macos") { "open" } else if cfg!(target_os = "windows") { "explorer" } else { "xdg-open" };
    std::process::Command::new(opener).arg(path).spawn().map(|_| ()).map_err(|er| format!("could not open {}: {er}", path.display()))
}

// ---- scans ------------------------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct ScanOptions {
    hosts: Vec<String>,
    active: bool,
    nuclei: bool,
}

#[tauri::command]
async fn start_scan(app: AppHandle, running: State<'_, Running>, opts: ScanOptions) -> Res<()> {
    let sc = scope()?;
    let stop = Arc::new(AtomicBool::new(false));
    {
        let mut cur = running.current.lock().map_err(e)?;
        if cur.is_some() {
            return Err("a scan is already running".into());
        }
        *cur = Some(stop.clone());
    }
    let req = ScanRequest {
        scope: sc,
        hosts: opts.hosts,
        active: opts.active,
        nuclei: opts.nuclei.then(NucleiOptions::default),
        db_path: paths::db_path(),
        audit_log: paths::audit_log_path(),
        threat_path: paths::config_dir().join("threat-data.json"),
        token_path: paths::config_dir().join("tokens.json"),
        system_proxy: false,
        stop,
    };
    let handle = app.clone();
    let progress: Progress = Arc::new(move |ev: ScanEvent| {
        let _ = handle.emit("scan-event", ev);
    });
    tauri::async_runtime::spawn(async move {
        let result = pipeline::run_scan(req, Some(progress)).await;
        if let Some(r) = app.try_state::<Running>() {
            if let Ok(mut c) = r.current.lock() {
                *c = None;
            }
        }
        let payload = match result {
            Ok(o) => serde_json::json!({ "ok": ui_api::scan_result_view(&o) }),
            Err(er) => serde_json::json!({ "error": e(er) }),
        };
        let _ = app.emit("scan-done", payload);
    });
    Ok(())
}

#[tauri::command]
fn stop_scan(running: State<'_, Running>) -> bool {
    match running.current.lock().ok().and_then(|c| c.clone()) {
        Some(flag) => {
            flag.store(true, Ordering::Relaxed);
            true
        }
        None => false,
    }
}

#[tauri::command]
fn scan_running(running: State<'_, Running>) -> bool {
    running.current.lock().map(|c| c.is_some()).unwrap_or(false)
}

// ---- feeds, audit, ownership ------------------------------------------------------------------------

fn feeds() -> Res<FeedClient> {
    FeedClient::new(FeedConfig { audit_log: Some(paths::audit_log_path()), ..FeedConfig::default() }).map_err(e)
}

#[tauri::command]
async fn kev_sync() -> Res<String> {
    let feeds = feeds()?;
    let mut st = store()?;
    let r = sync::sync_kev(&mut st, &feeds).await.map_err(|x| format!("KEV sync failed (the stored catalog was not changed): {x:#}"))?;
    let epss = sync::sync_epss(&mut st, &feeds).await.map(|n| format!("{n} EPSS scores")).unwrap_or_else(|x| format!("EPSS skipped: {x:#}"));
    Ok(format!("{r:?}; {epss}"))
}

#[tauri::command]
async fn run_audit(paths_in: Vec<String>) -> Res<String> {
    let req = AuditRequest {
        paths: paths_in.into_iter().map(PathBuf::from).collect(),
        db_path: paths::db_path(),
        audit_log: paths::audit_log_path(),
        offline: false,
        refresh: false,
        check_outdated: true,
        cache_ttl_secs: 24 * 3600,
    };
    let r = pipeline::run_audit(req, &paths::config_dir(), |_, _, _| {}).await.map_err(e)?;
    Ok(format!("audit saved as scan #{}; {} unchecked", r.scan_id, r.unchecked))
}

/// Read-only recon of one in-scope host (same ownership gate, scope check, rate limit and audit log as a scan).
#[tauri::command]
async fn run_recon(host: String, tools: Vec<String>) -> Res<vulnpilot_core::recon::ReconReport> {
    use vulnpilot_core::recon::Tool;
    let tools: Vec<Tool> = if tools.is_empty() {
        Tool::ALL.to_vec()
    } else {
        tools.iter().map(|t| Tool::parse(t).ok_or_else(|| format!("unknown recon tool `{t}`"))).collect::<Result<_, _>>()?
    };
    let mut report = pipeline::run_recon(pipeline::ReconRequest {
        scope: scope()?,
        host,
        tools,
        audit_log: paths::audit_log_path(),
        token_path: paths::config_dir().join("tokens.json"),
        system_proxy: false,
        stop: Arc::new(AtomicBool::new(false)),
        script_baseline: Some(paths::config_dir().join("script-baseline.json")),
        resolver: None,
    })
    .await
    .map_err(e)?;
    pipeline::finish_recon(&mut report, &paths::config_dir(), &paths::db_path());
    Ok(report)
}

/// Mirror an in-scope website and audit the packages it ships (same gates as a scan).
#[tauri::command]
async fn run_crawl(host: String, max_pages: usize) -> Res<pipeline::CrawlOutcome> {
    let safe: String = host.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect();
    pipeline::run_crawl(pipeline::CrawlRequest {
        scope: scope()?,
        host,
        options: vulnpilot_core::crawl::CrawlOptions { max_pages: max_pages.clamp(1, 500), mirror_dir: Some(paths::config_dir().join("crawl").join(safe)), ..Default::default() },
        audit_log: paths::audit_log_path(),
        token_path: paths::config_dir().join("tokens.json"),
        stop: Arc::new(AtomicBool::new(false)),
        resolver: None,
        audit: Some(pipeline::CrawlAudit { db_path: paths::db_path(), config_dir: paths::config_dir(), offline: false }),
    })
    .await
    .map_err(e)
}

// ---- Stack (technology detection): stored results, read-only -----------------------------------------------

#[derive(serde::Serialize)]
struct StackView {
    sites: Vec<vulnpilot_core::stack::StackReport>,
    changes: Vec<vulnpilot_core::stack::ChangeRecord>,
}

/// The last stored stack of every site plus the change log (newest first). Reads a local file only.
#[tauri::command]
fn stack_latest() -> StackView {
    let st = vulnpilot_core::stack::StackStore::load(&paths::config_dir().join("stack.json"));
    let mut changes = st.changes;
    changes.reverse();
    StackView { sites: st.latest.into_values().collect(), changes }
}

/// Write a CycloneDX BOM of the detected web components of every stored site into the reports folder.
#[tauri::command]
fn stack_sbom_export() -> Res<String> {
    let st = vulnpilot_core::stack::StackStore::load(&paths::config_dir().join("stack.json"));
    let sites: Vec<_> = st.latest.into_values().collect();
    if sites.is_empty() {
        return Err("no stack results yet: run Detect first".into());
    }
    let bom = vulnpilot_core::sbom::build_sites(&sites, time::OffsetDateTime::now_utc());
    let dir = paths::reports_dir();
    std::fs::create_dir_all(&dir).map_err(e)?;
    let file = dir.join("websites.stack.cdx.json");
    std::fs::write(&file, serde_json::to_string_pretty(&bom).map_err(e)?).map_err(e)?;
    Ok(format!("Stack SBOM written to {} ({} components)", file.display(), bom["components"].as_array().map(Vec::len).unwrap_or(0)))
}

// ---- External tools (nmap, httpx, dalfox, sqlmap, …) under the usual gates --------------------------------

#[derive(serde::Serialize)]
struct ToolInfo {
    id: String,
    summary: String,
    intensity: String,
    installed: bool,
    via_scan: bool,
}

/// The registered external tools and whether each is installed (for the Tools screen).
#[tauri::command]
fn tools_list() -> Vec<ToolInfo> {
    vulnpilot_core::tools::TOOLS
        .iter()
        .map(|t| ToolInfo {
            id: t.id.to_string(),
            summary: t.summary.to_string(),
            intensity: format!("{:?}", t.intensity).to_lowercase(),
            installed: vulnpilot_core::tools::installed(t.bin),
            via_scan: t.via_scan,
        })
        .collect()
}

/// Run one external tool against one in-scope host. Enforces ownership proof, scope, active opt-in, Tor-off.
#[tauri::command]
async fn tools_run(host: String, tool: String, active: bool, timeout: Option<u64>) -> Res<vulnpilot_core::tools::Outcome> {
    pipeline::run_tool(pipeline::ToolRequest {
        scope: scope()?,
        host,
        tool,
        active,
        audit_log: paths::audit_log_path(),
        token_path: paths::config_dir().join("tokens.json"),
        timeout: std::time::Duration::from_secs(timeout.unwrap_or(300)),
        resolver: None,
    })
    .await
    .map_err(e)
}

#[derive(serde::Serialize)]
struct LocalToolInfo {
    id: String,
    summary: String,
    installed: bool,
    /// Downloads a vulnerability database (refused in Tor mode).
    network: bool,
}

/// Tools that read a folder of your code (gitleaks, trivy, grype) rather than a host.
#[tauri::command]
fn tools_local_list() -> Vec<LocalToolInfo> {
    vulnpilot_core::tools::LOCAL_TOOLS
        .iter()
        .map(|t| LocalToolInfo { id: t.id.to_string(), summary: t.summary.to_string(), installed: vulnpilot_core::tools::installed(t.bin), network: t.network })
        .collect()
}

#[tauri::command]
async fn tools_run_local(tool: String, folder: String, timeout: Option<u64>) -> Res<vulnpilot_core::tools::Outcome> {
    use vulnpilot_core::tools;
    let t = tools::local_by_id(&tool).ok_or_else(|| format!("no such tool: {tool}"))?;
    let opts = tools::RunOptions { audit_log: Some(paths::audit_log_path()), timeout: std::time::Duration::from_secs(timeout.unwrap_or(300)), ..Default::default() };
    tools::run_local(t, std::path::Path::new(folder.trim()), vulnpilot_core::tor::is_on(), &opts).await.map_err(|r| r.to_string())
}

/// Open a screenshot a tool produced. Only files inside VulnPilot's own screenshots folder can be opened.
#[tauri::command]
fn open_artifact(path: String) -> Res<()> {
    let root = paths::config_dir().join("screenshots").canonicalize().map_err(|_| "no screenshots folder yet".to_string())?;
    let p = PathBuf::from(&path).canonicalize().map_err(|_| "that file no longer exists".to_string())?;
    if !p.starts_with(&root) {
        return Err("only screenshots saved by VulnPilot can be opened from here".into());
    }
    open_with_os(&p)
}

/// Opt-in public-record lookups (certificate transparency, Wayback, Common Crawl) for a host in scope. These
/// contact third-party archives, not your servers; see `vulnpilot_core::intel`.
#[tauri::command]
async fn intel_run(host: String, sources: Vec<String>) -> Res<vulnpilot_core::intel::IntelReport> {
    use vulnpilot_core::intel::Source;
    let sc = scope()?;
    let entry = sc.find_host(&host).cloned().ok_or_else(|| format!("{host} is not in the scope file"))?;
    let sources: Vec<Source> = if sources.is_empty() {
        Source::ALL.to_vec()
    } else {
        sources.iter().map(|s| Source::parse(s).ok_or_else(|| format!("unknown source `{s}`"))).collect::<Result<_, _>>()?
    };
    let audit = vulnpilot_core::audit::AuditLog::open(Some(&paths::audit_log_path())).map_err(e)?;
    vulnpilot_core::intel::run(&sc, &entry, &sources, &audit).await.map_err(e)
}

/// Write a CycloneDX SBOM for a project folder into the reports folder; returns a one-line summary.
#[tauri::command]
fn sbom_export(folder: String) -> Res<String> {
    let st = store().ok();
    let (label, bom, n) = vulnpilot_core::sbom::for_path(std::path::Path::new(folder.trim()), st.as_ref()).map_err(e)?;
    let dir = paths::reports_dir();
    std::fs::create_dir_all(&dir).map_err(e)?;
    let file = dir.join(format!("{label}.cdx.json"));
    std::fs::write(&file, serde_json::to_string_pretty(&bom).map_err(e)?).map_err(e)?;
    Ok(format!("SBOM written to {} ({n} components)", file.display()))
}

// ---- Traffic (read-only capture of your own browsing of in-scope sites) ------------------------------------

use vulnpilot_core::traffic::manager::{TrafficManager, TrafficSettings, TrafficStatus};

#[tauri::command]
fn traffic_status(m: State<'_, TrafficManager>) -> TrafficStatus {
    m.status(load_scope().1.as_ref())
}

#[tauri::command]
fn traffic_create_ca(m: State<'_, TrafficManager>) -> Res<TrafficStatus> {
    let sc = scope()?;
    m.create_ca(&sc).map_err(e)?;
    Ok(m.status(Some(&sc)))
}

#[tauri::command]
async fn traffic_trust_ca(m: State<'_, TrafficManager>) -> Res<TrafficStatus> {
    m.trust_ca().map_err(e)?;
    Ok(m.status(load_scope().1.as_ref()))
}

#[tauri::command]
fn traffic_remove_all(m: State<'_, TrafficManager>) -> Res<TrafficStatus> {
    m.remove_all().map_err(e)?;
    Ok(m.status(load_scope().1.as_ref()))
}

#[tauri::command]
async fn traffic_start(m: State<'_, TrafficManager>) -> Res<String> {
    let sc = scope()?;
    m.start(&sc, None).await.map_err(e)
}

#[tauri::command]
fn traffic_stop(m: State<'_, TrafficManager>) -> Res<Option<vulnpilot_core::traffic::session::Saved>> {
    let sc = scope()?;
    m.stop(&sc).map_err(e)
}

#[tauri::command]
fn traffic_save(m: State<'_, TrafficManager>) -> Res<Option<vulnpilot_core::traffic::session::Saved>> {
    let sc = scope()?;
    m.save_findings(&sc).map_err(e)
}

#[tauri::command]
fn traffic_list(m: State<'_, TrafficManager>, after: u64, limit: usize) -> Vec<vulnpilot_core::traffic::EntrySummary> {
    m.list(after, limit.min(5000))
}

#[tauri::command]
fn traffic_entry(m: State<'_, TrafficManager>, id: u64) -> Option<vulnpilot_core::traffic::Entry> {
    m.get(id)
}

#[tauri::command]
async fn traffic_replay(m: State<'_, TrafficManager>, id: u64) -> Res<(u16, usize)> {
    let sc = scope()?;
    m.replay(&sc, id).await.map_err(e)
}

#[tauri::command]
fn traffic_clear(m: State<'_, TrafficManager>) -> Res<()> {
    m.clear().map_err(e)
}

#[tauri::command]
fn traffic_set_settings(m: State<'_, TrafficManager>, settings: TrafficSettings) -> Res<TrafficSettings> {
    m.set_settings(settings).map_err(e)
}

// ---- Tor mode -----------------------------------------------------------------------------------------------

#[tauri::command]
fn tor_status(tor: State<'_, vulnpilot_core::tor::TorManager>) -> vulnpilot_core::tor::TorStatus {
    tor.status()
}

/// Turn Tor mode on or off. While it is on and not yet connected, every command that would send traffic fails.
#[tauri::command]
async fn tor_set(tor: State<'_, vulnpilot_core::tor::TorManager>, running: State<'_, Running>, enabled: bool, mode: String, socks: Option<String>) -> Res<vulnpilot_core::tor::TorStatus> {
    if running.current.lock().map(|c| c.is_some()).unwrap_or(false) {
        return Err("a scan is running: stop it before changing Tor mode".into());
    }
    let settings = TorSettings { enabled, mode: mode.clone(), socks: socks.clone() };
    let st = tor.set(enabled, &mode, socks, &paths::config_dir().join("tor")).await.map_err(e)?;
    ui_api::save_tor_settings(&settings).map_err(e)?;
    Ok(st)
}

#[tauri::command]
fn get_tor_settings() -> TorSettings {
    ui_api::tor_settings()
}

#[tauri::command]
fn get_ownership_info(host: String) -> Res<OwnershipInfo> {
    ui_api::ownership_info(&scope()?, &host).map_err(e)
}

#[tauri::command]
async fn check_ownership_cmd(host: String) -> Res<String> {
    let sc = scope()?;
    ui_api::check_ownership(&sc, &host).await.map_err(e)
}

pub fn run() {
    tauri::Builder::default()
        .manage(Running::default())
        .manage(vulnpilot_core::tor::TorManager::new())
        .manage(TrafficManager::new(&paths::config_dir(), &paths::db_path(), &paths::audit_log_path()).expect("cannot open the Traffic capture store"))
        .setup(|app| {
            // restore Tor mode as the user left it; traffic is blocked until it is connected
            let s = ui_api::tor_settings();
            if s.enabled {
                let mgr = app.state::<vulnpilot_core::tor::TorManager>().inner().clone();
                tauri::async_runtime::spawn(async move {
                    let _ = mgr.set(true, &s.mode, s.socks, &paths::config_dir().join("tor")).await;
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            scope_state,
            set_scope_path,
            add_target,
            get_overview,
            get_targets,
            get_findings,
            get_finding_detail,
            get_packages,
            get_kev_feed,
            get_history,
            get_scan_diff,
            open_report,
            start_scan,
            stop_scan,
            scan_running,
            kev_sync,
            run_audit,
            run_recon,
            tools_list,
            tools_run,
            tools_local_list,
            tools_run_local,
            open_artifact,
            intel_run,
            sbom_export,
            run_crawl,
            stack_latest,
            stack_sbom_export,
            get_ownership_info,
            tor_status,
            traffic_status,
            traffic_create_ca,
            traffic_trust_ca,
            traffic_remove_all,
            traffic_start,
            traffic_stop,
            traffic_save,
            traffic_list,
            traffic_entry,
            traffic_replay,
            traffic_clear,
            traffic_set_settings,
            tor_set,
            get_tor_settings,
            check_ownership_cmd,
        ])
        .run(tauri::generate_context!())
        .expect("error while running VulnPilot");
}
