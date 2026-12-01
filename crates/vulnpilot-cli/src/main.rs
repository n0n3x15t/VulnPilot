//! `vulnpilot-cli`: headless runner (launchd calls this).
//! Phase 3: `scan`, `audit` (dependencies via OSV), `kev sync|check|list`, `sync`, `history`, `report`,
//! `schedule`, `alert test`, `verify`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use time::format_description::well_known::Rfc3339;

use vulnpilot_core::alert::{self, AlertConfig, AlertMessage};
use vulnpilot_core::client::{ClientOptions, ScopedClient};
use vulnpilot_core::config::AuditSettings;
use vulnpilot_core::dep_audit::{self, AuditOptions, ProjectInput};
use vulnpilot_core::deps;
use vulnpilot_core::diff::ScanDiff;
use vulnpilot_core::dns::SystemDns;
use vulnpilot_core::feeds::{FeedClient, FeedConfig};
use vulnpilot_core::model::Severity;
use vulnpilot_core::ownership::{self, TokenStore};
use vulnpilot_core::paths;
use vulnpilot_core::render;
use vulnpilot_core::report::{ScanReport, Skipped};
use vulnpilot_core::scanner::{new_stop_flag, now, Scanner};
use vulnpilot_core::schedule;
use vulnpilot_core::scope::{HostEntry, Scope};
use vulnpilot_core::scoring;
use vulnpilot_core::store::Store;
use vulnpilot_core::sync;
use vulnpilot_core::threat::ThreatData;

#[derive(Parser)]
#[command(name = "vulnpilot-cli", version, about = "Defensive external vulnerability scanner (detect and advise; never exploits)")]
struct Cli {
    /// Path to scope.yaml
    #[arg(long, global = true, default_value = "scope.yaml")]
    scope: PathBuf,

    /// Scan history database (default: <config dir>/vulnpilot.db)
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan hosts from the scope file, record the result, diff it against history and alert on what is new
    Scan {
        /// Scan every host in scope
        #[arg(long, conflicts_with = "host")]
        all: bool,
        /// Scan one host (must be in scope)
        #[arg(long)]
        host: Option<String>,
        /// Allow active-tier checks on hosts with `active_ok: true`
        #[arg(long)]
        active: bool,
        /// Report formats to write: json, md, html (comma-separated)
        #[arg(long, value_delimiter = ',', default_value = "json")]
        report: Vec<ReportFormat>,
        /// Extra local KEV/EPSS/CVE data file (default: <config dir>/threat-data.json). Optional.
        #[arg(long)]
        threat_data: Option<PathBuf>,
        /// Directory for reports
        #[arg(long, default_value = "reports")]
        out: PathBuf,
        /// Audit log file (default: ~/Library/Logs/vulnpilot/audit.log on macOS)
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Honor HTTP(S)_PROXY from the environment
        #[arg(long)]
        system_proxy: bool,
        /// Do not send alerts (a dry run still records history)
        #[arg(long)]
        no_alert: bool,
    },
    /// Which packages do I run that are vulnerable (OSV) or outdated? Reads lockfiles; sends only package coordinates to OSV
    Audit {
        /// Project directories (default: `audit_paths` in config.yaml). Repeatable.
        #[arg(long = "path")]
        paths: Vec<PathBuf>,
        #[arg(long, value_delimiter = ',', default_value = "json")]
        report: Vec<ReportFormat>,
        #[arg(long, default_value = "reports")]
        out: PathBuf,
        /// Use cached OSV/registry answers only; send nothing
        #[arg(long)]
        offline: bool,
        /// Ignore cache freshness and ask again
        #[arg(long)]
        refresh: bool,
        /// Do not ask public registries what is newest (sends package names)
        #[arg(long)]
        no_outdated: bool,
        #[arg(long)]
        no_alert: bool,
    },
    /// CISA KEV tracker
    Kev {
        #[command(subcommand)]
        action: KevAction,
    },
    /// Refresh everything: KEV catalog, EPSS scores, cached OSV answers
    Sync,
    /// Print the DNS TXT record that proves you own a host, and check whether it is published
    Verify { host: String },
    /// List past scans, with what changed in each
    History {
        /// Only scans that included this host
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Re-render a stored scan or audit (`latest` or a scan id) to json, md and/or html
    Report {
        /// Scan id, or `latest`
        scan: String,
        #[arg(long, value_delimiter = ',', default_value = "html")]
        report: Vec<ReportFormat>,
        #[arg(long, default_value = "reports")]
        out: PathBuf,
    },
    /// Install or remove the launchd agents (host scans + KEV tracker; macOS)
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },
    /// Alert settings
    Alert {
        #[command(subcommand)]
        action: AlertAction,
    },
}

#[derive(Subcommand)]
enum KevAction {
    /// Download the CISA catalog and report what is new since the last sync
    Sync {
        /// Do not send the new-entries digest
        #[arg(long)]
        no_alert: bool,
    },
    /// Cross-match the catalog against what you run (components found by scans + audited packages). Exits 2 if any match
    Check {
        #[arg(long)]
        no_alert: bool,
    },
    /// Newest catalog entries first, marking the ones that affect you
    List {
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum ScheduleAction {
    /// Write the launchd agents (scan + KEV) to ~/Library/LaunchAgents. Does not load them; prints the launchctl commands
    Install {
        /// Hours between host scans (minimum 1)
        #[arg(long, alias = "interval-hours", default_value_t = 24)]
        scan_interval_hours: u64,
        /// Hours between KEV sync + check (minimum 1)
        #[arg(long, default_value_t = 12)]
        kev_interval_hours: u64,
        /// Write to this directory instead of ~/Library/LaunchAgents (required off macOS)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Print the plists instead of writing them
        #[arg(long)]
        print: bool,
    },
    /// Remove both agent files (unload them first with launchctl)
    Uninstall {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AlertAction {
    /// Send a test message to the configured webhook
    Test,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum ReportFormat {
    Json,
    Md,
    Html,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .with_writer(std::io::stderr)
        .init();

    match run(Cli::parse()).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let db_path = cli.db.clone().unwrap_or_else(paths::db_path);
    match cli.command {
        Command::Verify { host } => verify(&Scope::load(&cli.scope)?, &host).await,
        Command::Scan { all, host, active, report, threat_data, out, audit_log, system_proxy, no_alert } => {
            let scope = Scope::load(&cli.scope)?;
            scan(scope, ScanArgs { all, host, active, report, threat_data, out, audit_log, system_proxy, no_alert, db_path }).await
        }
        Command::Audit { paths: p, report, out, offline, refresh, no_outdated, no_alert } => {
            audit(&db_path, AuditArgs { paths: p, report, out, offline, refresh, no_outdated, no_alert }).await
        }
        Command::Kev { action } => match action {
            KevAction::Sync { no_alert } => kev_sync(&db_path, no_alert).await,
            KevAction::Check { no_alert } => kev_check(&db_path, no_alert).await,
            KevAction::List { limit } => kev_list(&db_path, limit),
        },
        Command::Sync => sync_all(&db_path).await,
        Command::History { host, limit } => history(&db_path, host.as_deref(), limit),
        Command::Report { scan, report, out } => report_cmd(&db_path, &scan, &report, &out),
        Command::Schedule { action } => schedule_cmd(action, &cli.scope),
        Command::Alert { action: AlertAction::Test } => alert_test().await,
    }
}

fn token_path() -> PathBuf {
    paths::config_dir().join("tokens.json")
}

fn feed_client() -> Result<FeedClient> {
    FeedClient::new(FeedConfig { audit_log: Some(paths::audit_log_path()), ..FeedConfig::default() })
}

fn open_store(db: &Path) -> Result<Store> {
    Store::open(db).with_context(|| format!("cannot open the history database {}", db.display()))
}

async fn verify(scope: &Scope, host: &str) -> Result<ExitCode> {
    let Some(entry) = scope.find_host(host) else {
        bail!("{host} is not in the scope file; add it to scope.yaml first (refusing to issue a token for an unlisted host)");
    };
    let mut store = TokenStore::load(&token_path())?;
    let token = store.token_for(entry.hostname())?;
    let [primary, alt] = ownership::record_names(entry.hostname());

    println!("Add this DNS TXT record to prove you own {}:\n", entry.hostname());
    println!("  {primary}.  TXT  \"{}\"", ownership::txt_value(&token));
    println!("  (or at {alt}.)\n");

    match SystemDns::new() {
        Ok(resolver) => match ownership::verify_host(&resolver, entry.hostname(), &token).await {
            ownership::Verification::Verified { record } => {
                println!("verified: found the token at {record}");
                Ok(ExitCode::SUCCESS)
            }
            other => {
                println!("not verified yet ({other:?}). DNS changes can take a while to propagate.");
                Ok(ExitCode::from(1))
            }
        },
        Err(e) => {
            println!("could not start a DNS resolver to check it now: {e}");
            Ok(ExitCode::from(1))
        }
    }
}

// ---- scan -------------------------------------------------------------------------------------------------

struct ScanArgs {
    all: bool,
    host: Option<String>,
    active: bool,
    report: Vec<ReportFormat>,
    threat_data: Option<PathBuf>,
    out: PathBuf,
    audit_log: Option<PathBuf>,
    system_proxy: bool,
    no_alert: bool,
    db_path: PathBuf,
}

async fn scan(scope: Scope, a: ScanArgs) -> Result<ExitCode> {
    // Pick targets. Anything named on the command line must already be in scope.
    let targets: Vec<HostEntry> = match (a.all, a.host) {
        (true, _) => scope.hosts.clone(),
        (false, Some(h)) => vec![scope
            .find_host(&h)
            .with_context(|| format!("{h} is not in the scope file: refusing to scan it"))?
            .clone()],
        (false, None) => bail!("choose what to scan: --all or --host <HOST>"),
    };

    // Ownership gate: fail closed.
    let mut skipped: Vec<Skipped> = Vec::new();
    let mut runnable: Vec<HostEntry> = Vec::new();
    if scope.require_ownership_proof {
        let store = TokenStore::load(&token_path())?;
        let resolver = SystemDns::new().context("cannot start DNS resolver for ownership checks")?;
        for t in targets {
            let Some(token) = store.get(t.hostname()).map(str::to_string) else {
                skipped.push(Skipped {
                    host: t.host.clone(),
                    reason: format!("no ownership token yet. Run: vulnpilot-cli verify {}", t.hostname()),
                });
                continue;
            };
            match ownership::verify_host(&resolver, t.hostname(), &token).await {
                v if v.is_verified() => runnable.push(t),
                other => skipped.push(Skipped {
                    host: t.host.clone(),
                    reason: format!("ownership not proven ({other:?}). Run: vulnpilot-cli verify {}", t.hostname()),
                }),
            }
        }
    } else {
        runnable = targets;
    }
    for s in &skipped {
        eprintln!("skipped {}: {}", s.host, s.reason);
    }

    let stop = new_stop_flag();
    {
        let stop = stop.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                eprintln!("\nstop requested: finishing the in-flight request and halting");
                stop.store(true, Ordering::Relaxed);
            }
        });
    }

    // History store (also the home of the KEV/EPSS data that `sync` fetched). Optional: a problem here is
    // loud but never blocks the scan itself.
    let mut store = match Store::open(&a.db_path) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("WARNING: history database unavailable ({e:#}); scanning without history, KEV or EPSS data from `sync`");
            None
        }
    };

    let audit_path = a.audit_log.unwrap_or_else(paths::audit_log_path);
    let threat_path = a.threat_data.unwrap_or_else(|| paths::config_dir().join("threat-data.json"));
    let mut threat_data = ThreatData::load(&threat_path)?.with_seed();
    if let Some(s) = &store {
        match s.threat_data() {
            Ok(t) => threat_data = threat_data.merge(t),
            Err(e) => eprintln!("WARNING: could not read KEV/EPSS data from the database: {e:#}"),
        }
    }
    let threat = Arc::new(threat_data);
    let scope_copy = scope.clone();
    let client = ScopedClient::new(
        scope,
        ClientOptions {
            audit_log: Some(audit_path.clone()),
            stop: stop.clone(),
            active_enabled: a.active,
            system_proxy: a.system_proxy,
            ..Default::default()
        },
    )?;
    let scanner = Scanner::new(client, a.active)
        .with_dns(Arc::new(SystemDns::new().context("cannot start DNS resolver")?))
        .with_threat(threat.clone());

    let started = now();
    let mut results = Vec::new();
    for h in &runnable {
        eprintln!("scanning {} ...", h.host);
        results.push(scanner.scan_host(h).await);
        if stop.load(Ordering::Relaxed) {
            break;
        }
    }

    let mode = if a.active { "active" } else { "passive" };
    let note = scoring::score_hosts(&scope_copy, &threat, &mut results);
    let mut rep = ScanReport::new(mode, started, results, skipped).with_scoring_note(note);

    // Record history and diff. This also carries each finding's true `first_seen` into the report.
    let diff: Option<ScanDiff> = if rep.hosts.is_empty() {
        eprintln!("nothing was scanned, so nothing was recorded in history");
        None
    } else if let Some(s) = store.as_mut() {
        match s.save_scan(&mut rep, &scope_copy) {
            Ok(saved) => {
                println!("history: recorded as scan #{} ({})", saved.id, a.db_path.display());
                Some(saved.diff)
            }
            Err(e) => {
                eprintln!("WARNING: could not record scan history: {e:#}");
                None
            }
        }
    } else {
        None
    };

    print_summary(&rep);
    if let Some(d) = &diff {
        print_diff(d);
    }

    let stamp = rep.started_at.format(&Rfc3339).unwrap_or_default().replace(':', "-");
    write_reports(&rep, &a.report, &a.out, &stamp)?;
    println!("audit log: {}", audit_path.display());

    if !a.no_alert {
        if let Some(d) = &diff {
            send_scan_alerts(&rep, d, store.as_mut()).await;
        }
    }

    // Exit codes for CI: 2 = Critical/High or exploited-in-the-wild found; 3 = scan incomplete (a host was
    // skipped, unreachable or stopped), so "no findings" cannot be mistaken for "clean"; 0 = all clear.
    let incomplete = !rep.skipped.is_empty()
        || rep.hosts.is_empty()
        || rep.hosts.iter().any(|h| !h.reachable)
        || stop.load(Ordering::Relaxed);
    Ok(exit_for(&rep, incomplete))
}

fn exit_for(rep: &ScanReport, incomplete: bool) -> ExitCode {
    if rep.has_blocking() {
        ExitCode::from(2)
    } else if incomplete {
        eprintln!("incomplete: not everything requested was checked (exit 3)");
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    }
}

// ---- audit ------------------------------------------------------------------------------------------------

struct AuditArgs {
    paths: Vec<PathBuf>,
    report: Vec<ReportFormat>,
    out: PathBuf,
    offline: bool,
    refresh: bool,
    no_outdated: bool,
    no_alert: bool,
}

/// Project label from a path: its directory name, made unique if two paths share one.
fn project_labels(paths: &[PathBuf]) -> Vec<String> {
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

async fn audit(db: &Path, a: AuditArgs) -> Result<ExitCode> {
    let settings = AuditSettings::load(&paths::config_file())?;
    let dirs = if a.paths.is_empty() { settings.paths.clone() } else { a.paths.clone() };
    if dirs.is_empty() {
        bail!("no project to audit: pass --path <dir> (repeatable) or set `audit_paths:` in {}", paths::config_file().display());
    }

    let mut store = open_store(db)?;
    let mut threat = ThreatData::default();
    threat = threat.merge(store.threat_data()?).merge(ThreatData::load(&paths::config_dir().join("threat-data.json"))?);

    let labels = project_labels(&dirs);
    let mut projects = Vec::new();
    for (dir, label) in dirs.iter().zip(&labels) {
        match deps::discover(dir) {
            Ok(found) => {
                eprintln!("auditing {label}: {} package(s) from {} file(s)", found.packages.len(), found.files.len());
                projects.push(ProjectInput { label: label.clone(), found });
            }
            Err(e) => bail!("cannot audit {}: {e:#}", dir.display()),
        }
    }

    let feeds = feed_client()?;
    let opts = AuditOptions {
        offline: a.offline,
        refresh: a.refresh,
        check_outdated: settings.check_outdated && !a.no_outdated,
        cache_ttl_secs: settings.cache_ttl_hours as i64 * 3600,
    };
    if !opts.offline {
        eprintln!("asking OSV about package versions (sends ecosystem, name and version only){}", if opts.check_outdated { " and public registries about package names" } else { "" });
    }

    let mut outcome = dep_audit::run_audit(&mut store, &feeds, projects, &threat, &opts).await?;
    let note = scoring::score_hosts_with(None, &threat, &mut outcome.report.hosts);
    outcome.report.scoring_note = note;

    let saved = dep_audit::save_audit(&mut store, &mut outcome)?;
    println!("history: recorded as scan #{} ({})", saved.id, db.display());
    print_summary(&outcome.report);
    for n in &outcome.notes {
        println!("note: {n}");
    }
    print_diff(&saved.diff);

    let stamp = outcome.report.started_at.format(&Rfc3339).unwrap_or_default().replace(':', "-");
    write_reports(&outcome.report, &a.report, &a.out, &format!("{stamp}-audit"))?;

    if !a.no_alert {
        send_scan_alerts(&outcome.report, &saved.diff, Some(&mut store)).await;
    }

    let incomplete = outcome.unchecked > 0 || outcome.report.hosts.iter().any(|h| !h.reachable || !h.errors.is_empty());
    Ok(exit_for(&outcome.report, incomplete))
}

// ---- kev / sync ---------------------------------------------------------------------------------------------

async fn send_message(msg: &AlertMessage, cfg: &AlertConfig) -> bool {
    let sinks = match alert::sinks_from_config(cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("WARNING: alert not sent: {e:#}");
            return false;
        }
    };
    if sinks.is_empty() {
        eprintln!(
            "alert: not sent, no alert sink is configured (put `slack_webhook: https://...` in {}, or set VULNPILOT_SLACK_WEBHOOK)",
            paths::config_file().display()
        );
        return false;
    }
    let mut ok = true;
    for (name, result) in alert::dispatch(&sinks, msg).await {
        match result {
            Ok(()) => println!("alert: sent to {name}{}", if msg.urgent { " (urgent)" } else { "" }),
            Err(e) => {
                ok = false;
                eprintln!("WARNING: alert to {name} failed: {e:#}");
            }
        }
    }
    ok
}

fn load_alert_config() -> Option<AlertConfig> {
    match AlertConfig::load(&paths::config_file()) {
        Ok((cfg, warnings)) => {
            for w in warnings {
                eprintln!("WARNING: {w}");
            }
            Some(cfg)
        }
        Err(e) => {
            eprintln!("WARNING: alert settings could not be read, no alert sent: {e:#}");
            None
        }
    }
}

async fn kev_sync(db: &Path, no_alert: bool) -> Result<ExitCode> {
    let mut store = open_store(db)?;
    let feeds = feed_client()?;
    let r = sync::sync_kev(&mut store, &feeds).await.context("KEV sync failed (the stored catalog was not changed)")?;
    if r.initial_import {
        println!("KEV: imported {} entries (first sync, so none are treated as new events)", r.total);
        return Ok(ExitCode::SUCCESS);
    }
    println!("KEV: {} entries in the catalog, {} new since the last sync", r.total, r.new_entries.len());
    for e in r.new_entries.iter().take(20) {
        println!("  + {}  {} {}: {}  (due {})", e.cve, e.vendor, e.product, e.name, e.due_date.as_deref().unwrap_or("-"));
    }
    if r.new_entries.len() > 20 {
        println!("  ... and {} more", r.new_entries.len() - 20);
    }
    if !no_alert && !r.new_entries.is_empty() {
        if let Some(cfg) = load_alert_config() {
            if cfg.kev_digest {
                if let Some(msg) = alert::build_kev_digest(&r.new_entries) {
                    send_message(&msg, &cfg).await;
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn kev_check(db: &Path, no_alert: bool) -> Result<ExitCode> {
    let mut store = open_store(db)?;
    if store.kev_count()? == 0 {
        bail!("the KEV catalog is empty: run `vulnpilot-cli kev sync` first");
    }
    let check = sync::kev_check(&mut store)?;
    if check.matches.is_empty() {
        println!("KEV: nothing you run is on the CISA exploited-in-the-wild list.");
        println!("(host-side matches need CVE data from scans; run `audit` for packages and `scan` for hosts so there is something to match.)");
        return Ok(ExitCode::SUCCESS);
    }
    println!("KEV: {} CVE(s) on the CISA exploited-in-the-wild list affect what you run. FIX ASAP:\n", check.matches.len());
    let new_keys: std::collections::BTreeSet<&str> = check.new.iter().map(|m| m.key.as_str()).collect();
    for m in &check.matches {
        println!("  {}  {}  ({})  {}", m.cve, m.subject, m.location, if new_keys.contains(m.key.as_str()) { "NEW" } else { "already alerted" });
        let mut bits = Vec::new();
        if let Some(d) = &m.info.due_date {
            bits.push(format!("CISA due {d}"));
        }
        if m.info.ransomware {
            bits.push("used in ransomware campaigns".to_string());
        }
        if let Some(f) = &m.fixed_version {
            bits.push(format!("upgrade to >= {f}"));
        }
        if let Some(e) = m.epss {
            bits.push(format!("EPSS {:.0}%", e * 100.0));
        }
        if !bits.is_empty() {
            println!("      {}", bits.join(" · "));
        }
        if let Some(a) = m.info.required_action.as_deref().filter(|a| !a.is_empty()) {
            println!("      required action: {}", a.chars().take(140).collect::<String>());
        }
    }

    if !no_alert && !check.new.is_empty() {
        if let Some(cfg) = load_alert_config() {
            let refs: Vec<&_> = check.new.iter().collect();
            if let Some(msg) = alert::build_kev_match_alert(&refs) {
                // only remember it as alerted if it was actually delivered, so a missing webhook cannot swallow it
                if send_message(&msg, &cfg).await {
                    sync::mark_alerted(&mut store, &check.new)?;
                }
            }
        }
    }
    Ok(ExitCode::from(2))
}

fn kev_list(db: &Path, limit: usize) -> Result<ExitCode> {
    if !db.exists() {
        println!("no KEV data yet: run `vulnpilot-cli kev sync`.");
        return Ok(ExitCode::SUCCESS);
    }
    let mut store = open_store(db)?;
    let entries = store.kev_entries(limit)?;
    if entries.is_empty() {
        println!("the KEV catalog is empty: run `vulnpilot-cli kev sync`.");
        return Ok(ExitCode::SUCCESS);
    }
    let mine: std::collections::BTreeSet<String> = sync::kev_check(&mut store)?.matches.into_iter().map(|m| m.cve).collect();
    println!("{} entries in the catalog; newest {}:\n", store.kev_count()?, entries.len());
    for e in entries {
        let flag = if mine.contains(&e.cve) { "  <- AFFECTS YOU: fix ASAP" } else { "" };
        println!("  {}  {}  {} {}: {}{flag}", e.date_added.as_deref().unwrap_or("----------"), e.cve, e.vendor, e.product, e.name);
    }
    Ok(ExitCode::SUCCESS)
}

async fn sync_all(db: &Path) -> Result<ExitCode> {
    let mut store = open_store(db)?;
    let feeds = feed_client()?;
    let mut failed = false;

    match sync::sync_kev(&mut store, &feeds).await {
        Ok(r) if r.initial_import => println!("KEV   ok: imported {} entries", r.total),
        Ok(r) => println!("KEV   ok: {} entries, {} new", r.total, r.new_entries.len()),
        Err(e) => {
            failed = true;
            eprintln!("KEV   FAILED: {e:#}");
        }
    }
    match sync::sync_epss(&mut store, &feeds).await {
        Ok(0) => println!("EPSS  ok: nothing to look up yet (no CVEs in findings or audits)"),
        Ok(n) => println!("EPSS  ok: {n} score(s) refreshed"),
        Err(e) => {
            failed = true;
            eprintln!("EPSS  FAILED: {e:#}");
        }
    }
    match sync::refresh_osv(&mut store, &feeds).await {
        Ok(r) if r.requested == 0 => println!("OSV   ok: no cached package answers yet (run `audit` first)"),
        Ok(r) => {
            println!("OSV   {}: {}/{} cached package version(s) refreshed", if r.refreshed == r.requested { "ok" } else { "PARTIAL" }, r.refreshed, r.requested);
            failed |= r.refreshed < r.requested;
            for n in r.notes {
                eprintln!("      {n}");
            }
        }
        Err(e) => {
            failed = true;
            eprintln!("OSV   FAILED: {e:#}");
        }
    }
    println!("Nuclei templates: not part of Phase 3 (arrives with Nuclei in Phase 4).");
    Ok(if failed { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

// ---- alerts / reports / history ---------------------------------------------------------------------------

async fn send_scan_alerts(rep: &ScanReport, diff: &ScanDiff, store: Option<&mut Store>) {
    let Some(cfg) = load_alert_config() else { return };
    let Some(msg) = alert::build_scan_alert(rep, diff, cfg.min_severity) else { return };
    if send_message(&msg, &cfg).await {
        // This alert already announced any exploited-in-the-wild findings: `kev check` must not repeat them.
        if let Some(store) = store {
            let kev: Vec<&vulnpilot_core::Finding> = diff
                .new_findings()
                .into_iter()
                .chain(diff.escalations().into_iter().map(|e| &e.finding))
                .filter(|f| f.kev)
                .collect();
            if let Err(e) = sync::mark_findings_alerted(store, &kev) {
                eprintln!("WARNING: could not record which KEV findings were alerted: {e:#}");
            }
        }
    }
}

async fn alert_test() -> Result<ExitCode> {
    let (cfg, warnings) = AlertConfig::load(&paths::config_file())?;
    for w in warnings {
        eprintln!("WARNING: {w}");
    }
    let sinks = alert::sinks_from_config(&cfg)?;
    if sinks.is_empty() {
        println!("no alert sink is configured. Put `slack_webhook: https://hooks.slack.com/services/...` in {} (chmod 600), or set VULNPILOT_SLACK_WEBHOOK.", paths::config_file().display());
        return Ok(ExitCode::from(1));
    }
    let mut ok = true;
    for (name, r) in alert::dispatch(&sinks, &AlertMessage::test()).await {
        match r {
            Ok(()) => println!("{name}: test message sent"),
            Err(e) => {
                ok = false;
                eprintln!("{name}: FAILED: {e:#}");
            }
        }
    }
    Ok(if ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

fn write_reports(rep: &ScanReport, formats: &[ReportFormat], out: &Path, stamp: &str) -> Result<()> {
    std::fs::create_dir_all(out)?;
    for f in formats {
        let (ext, body) = match f {
            ReportFormat::Json => ("json", rep.to_json()?),
            ReportFormat::Md => ("md", render::to_markdown(rep)),
            ReportFormat::Html => ("html", render::to_html(rep)?),
        };
        let path = out.join(format!("vulnpilot-scan-{stamp}.{ext}"));
        std::fs::write(&path, body)?;
        println!("report: {}", path.display());
    }
    Ok(())
}

fn history(db: &Path, host: Option<&str>, limit: usize) -> Result<ExitCode> {
    if !db.exists() {
        println!("no scan history yet ({} does not exist). Run a scan first.", db.display());
        return Ok(ExitCode::SUCCESS);
    }
    let store = Store::open(db)?;
    let scans = store.list_scans(limit, host)?;
    if scans.is_empty() {
        println!("no scans recorded{}.", host.map(|h| format!(" for {h}")).unwrap_or_default());
        return Ok(ExitCode::SUCCESS);
    }
    println!("{:>4}  {:<16}  {:<7}  {:>5}  {:>4} {:>4} {:>4} {:>4} {:>4}   {:>4} {:>8} {:>5}", "id", "started (UTC)", "mode", "hosts", "crit", "high", "med", "low", "info", "new", "resolved", "esc");
    for s in scans {
        let c = |k: &str| s.counts.get(k).copied().unwrap_or(0);
        let d = store.diff_scan(s.id)?;
        let (n, r, e) = (d.new_findings().len(), d.resolved_findings().len(), d.escalations().len());
        let started: String = s.started_at.replace('T', " ").chars().take(16).collect();
        let down = if s.unreachable > 0 { format!("   <- {} host(s) unreachable: zeros here mean unknown, not clean", s.unreachable) } else { String::new() };
        println!(
            "{:>4}  {:<16}  {:<7}  {:>5}  {:>4} {:>4} {:>4} {:>4} {:>4}   {:>4} {:>8} {:>5}{down}",
            s.id, started, s.mode, s.host_count, c("critical"), c("high"), c("medium"), c("low"), c("info"), n, r, e
        );
    }
    println!("\nOpen one: vulnpilot-cli report <id> --report html");
    Ok(ExitCode::SUCCESS)
}

fn report_cmd(db: &Path, scan: &str, formats: &[ReportFormat], out: &Path) -> Result<ExitCode> {
    if !db.exists() {
        bail!("no scan history yet ({} does not exist)", db.display());
    }
    let store = Store::open(db)?;
    let id = if scan.eq_ignore_ascii_case("latest") {
        store.latest_scan_id()?.context("no scans recorded yet")?
    } else {
        scan.parse::<i64>().with_context(|| format!("`{scan}` is not a scan id (use a number or `latest`)"))?
    };
    let rep = store.load_report(id)?;
    let stamp = format!("{}-scan{id}", rep.started_at.format(&Rfc3339).unwrap_or_default().replace(':', "-"));
    write_reports(&rep, formats, out, &stamp)?;
    Ok(ExitCode::SUCCESS)
}

fn schedule_cmd(action: ScheduleAction, scope_path: &Path) -> Result<ExitCode> {
    match action {
        ScheduleAction::Install { scan_interval_hours, kev_interval_hours, dir, print } => {
            if dir.is_none() && !cfg!(target_os = "macos") && !print {
                bail!("launchd is macOS only. Use --print to preview the agents, or --dir <folder> to write them elsewhere.");
            }
            // Fail early on a bad scope file rather than at 3am.
            Scope::load(scope_path)?;
            let scope_abs = std::fs::canonicalize(scope_path).with_context(|| format!("cannot find {}", scope_path.display()))?;
            let exe = std::env::current_exe()?.canonicalize()?;
            if exe.to_string_lossy().contains("/target/debug/") {
                eprintln!("note: this is a debug build. For a scheduled job, run `cargo build --release` and install from target/release/vulnpilot-cli.");
            }
            let reports = paths::reports_dir();
            let reports = if reports.is_absolute() { reports } else { std::env::current_dir()?.join(reports) };
            let home = std::env::var("VULNPILOT_HOME").ok();
            let scan = schedule::scan_agent(&exe, &scope_abs, scan_interval_hours, &reports, &paths::log_dir(), home.clone())?;
            let kev = schedule::kev_agent(&exe, kev_interval_hours, &paths::log_dir(), home)?;
            if print {
                print!("{}", schedule::render_plist(&scan));
                println!("\n<!-- ======================= second agent ======================= -->\n");
                print!("{}", schedule::render_plist(&kev));
                return Ok(ExitCode::SUCCESS);
            }
            let dir = dir.unwrap_or_else(schedule::launch_agents_dir);
            let scan_path = schedule::install(&dir, &scan)?;
            let kev_path = schedule::install(&dir, &kev)?;
            println!("wrote {}\n  runs: vulnpilot-cli scan --all every {scan_interval_hours}h; reports in {}", scan_path.display(), reports.display());
            println!("wrote {}\n  runs: vulnpilot-cli kev sync && kev check every {kev_interval_hours}h", kev_path.display());
            println!("logs in {}", paths::log_dir().display());
            println!("\nThe agents are written but NOT loaded. To start them:\n");
            for p in [&scan_path, &kev_path] {
                println!("  plutil -lint {}", p.display());
                println!("  launchctl load {}", p.display());
            }
            println!("\nRun one right now:   launchctl start {}   (or {})", schedule::SCAN_LABEL, schedule::KEV_LABEL);
            println!("Stop them:");
            for p in [&scan_path, &kev_path] {
                println!("  launchctl unload {}", p.display());
            }
            println!("\nScheduled jobs do not see your shell environment: put `slack_webhook:` in {} (chmod 600), not just an exported variable.", paths::config_file().display());
            println!("Run `vulnpilot-cli kev sync` once by hand first, so the first scheduled check has a catalog to compare with.");
            Ok(ExitCode::SUCCESS)
        }
        ScheduleAction::Uninstall { dir } => {
            let dir = dir.unwrap_or_else(schedule::launch_agents_dir);
            for label in [schedule::SCAN_LABEL, schedule::KEV_LABEL] {
                let plist = schedule::plist_path(&dir, label);
                if plist.exists() {
                    println!("If it is loaded, unload it first:  launchctl unload {}", plist.display());
                }
                match schedule::uninstall(&dir, label)? {
                    Some(p) => println!("removed {}", p.display()),
                    None => println!("nothing to remove: {} is not installed", plist.display()),
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_summary(rep: &ScanReport) {
    println!();
    for h in &rep.hosts {
        println!("{}", h.host);
        if !h.reachable {
            println!("  UNREACHABLE / NOT ASSESSED: {}", h.errors.join("; "));
            continue;
        }
        let fs = scoring::rank(h.findings.iter());
        if fs.is_empty() && h.errors.is_empty() {
            println!("  no findings");
        }
        for f in fs {
            let kev = if f.kev { "  <- FIX ASAP: exploited in the wild" } else { "" };
            println!("  {:>5.1}  [{:<8}] {}  {}{kev}", f.score, f.severity.label(), f.title, f.endpoint);
        }
        for s in &h.skipped_checks {
            println!("  skipped: {s}");
        }
        for n in &h.notes {
            println!("  note: {n}");
        }
        for e in &h.errors {
            println!("  incomplete: {e}");
        }
    }
    if let Some(n) = &rep.scoring_note {
        println!("\nnote: {n}");
    }
    println!();
    println!(
        "critical {} · high {} · medium {} · low {} · info {}",
        rep.count(Severity::Critical),
        rep.count(Severity::High),
        rep.count(Severity::Medium),
        rep.count(Severity::Low),
        rep.count(Severity::Info)
    );
}

fn print_diff(d: &ScanDiff) {
    println!();
    println!(
        "since the previous scan: {} new · {} resolved · {} escalated · {} still open",
        d.new_findings().len(),
        d.resolved_findings().len(),
        d.escalations().len(),
        d.still_open_findings().len()
    );
    for h in &d.hosts {
        if !h.assessed {
            println!("  {}: not assessed (unreachable or nothing to check), nothing compared", h.host);
            continue;
        }
        if h.first_scan {
            println!("  {}: first scan of this host, so everything is new (this is the baseline)", h.host);
            continue;
        }
        for f in &h.new {
            println!("  + new       [{}] {}  {}", f.severity.label(), f.title, f.endpoint);
        }
        for e in &h.escalated {
            println!(
                "  ^ escalated [{} -> {}] {}  {}{}",
                e.from.label(),
                e.finding.severity.label(),
                e.finding.title,
                e.finding.endpoint,
                if e.became_kev { "  (now exploited in the wild)" } else { "" }
            );
        }
        for f in &h.resolved {
            println!("  - resolved  [{}] {}  {}", f.severity.label(), f.title, f.endpoint);
        }
        if !h.unverified.is_empty() {
            println!(
                "  ? {} earlier finding(s) not re-checked this time (their check did not run to completion), so not counted as fixed",
                h.unverified.len()
            );
        }
    }
}
