//! `vulnpilot-cli`: headless runner (launchd calls this).
//! Phase 2: `scan` (now with history, diff and alerts), `history`, `report`, `schedule`, `alert test`, `verify`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use time::format_description::well_known::Rfc3339;

use vulnpilot_core::alert::{self, AlertConfig, AlertMessage};
use vulnpilot_core::client::{ClientOptions, ScopedClient};
use vulnpilot_core::diff::ScanDiff;
use vulnpilot_core::dns::SystemDns;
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
        /// Local KEV/EPSS/CVE data file (default: <config dir>/threat-data.json). Optional.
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
    /// Re-render a stored scan (`latest` or a scan id) to json, md and/or html
    Report {
        /// Scan id, or `latest`
        scan: String,
        #[arg(long, value_delimiter = ',', default_value = "html")]
        report: Vec<ReportFormat>,
        #[arg(long, default_value = "reports")]
        out: PathBuf,
    },
    /// Install or remove the launchd agent that scans on a schedule (macOS)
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
enum ScheduleAction {
    /// Write ~/Library/LaunchAgents/com.vulnpilot.scan.plist (does not load it; prints the launchctl commands)
    Install {
        /// Hours between scans (minimum 1)
        #[arg(long, default_value_t = 24)]
        interval_hours: u64,
        /// Write to this directory instead of ~/Library/LaunchAgents (required off macOS)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Print the plist instead of writing it
        #[arg(long)]
        print: bool,
    },
    /// Remove the agent file (unload it first with launchctl)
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
        Command::History { host, limit } => history(&db_path, host.as_deref(), limit),
        Command::Report { scan, report, out } => report_cmd(&db_path, &scan, &report, &out),
        Command::Schedule { action } => schedule_cmd(action, &cli.scope),
        Command::Alert { action: AlertAction::Test } => alert_test().await,
    }
}

fn token_path() -> PathBuf {
    paths::config_dir().join("tokens.json")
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

    let audit_path = a.audit_log.unwrap_or_else(paths::audit_log_path);
    let threat_path = a.threat_data.unwrap_or_else(|| paths::config_dir().join("threat-data.json"));
    let threat = Arc::new(ThreatData::load(&threat_path)?.with_seed());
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
    // A history failure is loud but never hides the scan results.
    let diff: Option<ScanDiff> = if rep.hosts.is_empty() {
        eprintln!("nothing was scanned, so nothing was recorded in history");
        None
    } else {
        match Store::open(&a.db_path).and_then(|mut s| s.save_scan(&mut rep, &scope_copy)) {
            Ok(saved) => {
                println!("history: recorded as scan #{} ({})", saved.id, a.db_path.display());
                Some(saved.diff)
            }
            Err(e) => {
                eprintln!("WARNING: could not record scan history: {e:#}");
                None
            }
        }
    };

    print_summary(&rep);
    if let Some(d) = &diff {
        print_diff(d);
    }

    std::fs::create_dir_all(&a.out)?;
    let stamp = rep.started_at.format(&Rfc3339).unwrap_or_default().replace(':', "-");
    write_reports(&rep, &a.report, &a.out, &stamp)?;
    println!("audit log: {}", audit_path.display());

    if !a.no_alert {
        if let Some(d) = &diff {
            send_alerts(&rep, d).await;
        }
    }

    // Exit codes for CI: 2 = Critical/High found; 3 = scan incomplete (a host was skipped, unreachable
    // or stopped), so "no findings" cannot be mistaken for "clean"; 0 = scanned everything, nothing blocking.
    let incomplete = !rep.skipped.is_empty()
        || rep.hosts.is_empty()
        || rep.hosts.iter().any(|h| !h.reachable)
        || stop.load(Ordering::Relaxed);
    Ok(if rep.has_blocking() {
        ExitCode::from(2)
    } else if incomplete {
        eprintln!("scan incomplete: not every requested host was scanned (exit 3)");
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    })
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

async fn send_alerts(rep: &ScanReport, diff: &ScanDiff) {
    let (cfg, warnings) = match AlertConfig::load(&paths::config_file()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("WARNING: alert settings could not be read, no alert sent: {e:#}");
            return;
        }
    };
    for w in warnings {
        eprintln!("WARNING: {w}");
    }
    let Some(msg) = alert::build_scan_alert(rep, diff, cfg.min_severity) else { return };
    let sinks = match alert::sinks_from_config(&cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("WARNING: alert not sent: {e:#}");
            return;
        }
    };
    if sinks.is_empty() {
        eprintln!(
            "alert: {} new/escalated finding(s) would trigger an alert, but no alert sink is configured \
             (put `slack_webhook: https://...` in {}, or set VULNPILOT_SLACK_WEBHOOK)",
            msg.lines.len() + msg.more,
            paths::config_file().display()
        );
        return;
    }
    for (name, result) in alert::dispatch(&sinks, &msg).await {
        match result {
            Ok(()) => println!("alert: sent to {name}{}", if msg.urgent { " (urgent: exploited in the wild)" } else { "" }),
            Err(e) => eprintln!("WARNING: alert to {name} failed: {e:#}"),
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
        ScheduleAction::Install { interval_hours, dir, print } => {
            if dir.is_none() && !cfg!(target_os = "macos") && !print {
                bail!("launchd is macOS only. Use --print to preview the agent, or --dir <folder> to write it elsewhere.");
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
            let spec = schedule::scan_agent(&exe, &scope_abs, interval_hours, &reports, &paths::log_dir(), std::env::var("VULNPILOT_HOME").ok())?;
            if print {
                print!("{}", schedule::render_plist(&spec));
                return Ok(ExitCode::SUCCESS);
            }
            let dir = dir.unwrap_or_else(schedule::launch_agents_dir);
            let path = schedule::install(&dir, &spec)?;
            println!("wrote {}", path.display());
            println!("  runs: vulnpilot-cli scan --all every {interval_hours}h; reports in {}; logs in {}", reports.display(), paths::log_dir().display());
            println!("\nThe agent is written but NOT loaded. To start it:\n");
            println!("  plutil -lint {}", path.display());
            println!("  launchctl load {}", path.display());
            println!("\nRun it once right now:   launchctl start {}", schedule::SCAN_LABEL);
            println!("Stop it:                 launchctl unload {}", path.display());
            println!("\nScheduled jobs do not see your shell environment: put `slack_webhook:` in {} (chmod 600), not just an exported variable.", paths::config_file().display());
            Ok(ExitCode::SUCCESS)
        }
        ScheduleAction::Uninstall { dir } => {
            let dir = dir.unwrap_or_else(schedule::launch_agents_dir);
            let plist = schedule::plist_path(&dir, schedule::SCAN_LABEL);
            if plist.exists() {
                println!("If it is loaded, unload it first:  launchctl unload {}", plist.display());
            }
            match schedule::uninstall(&dir, schedule::SCAN_LABEL)? {
                Some(p) => println!("removed {}", p.display()),
                None => println!("nothing to remove: {} is not installed", plist.display()),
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
            println!("  UNREACHABLE: {}", h.errors.join("; "));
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
            println!("  {}: not assessed (unreachable), nothing compared", h.host);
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
