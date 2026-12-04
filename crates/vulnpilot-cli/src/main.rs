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
use vulnpilot_core::config::AuditSettings;
use vulnpilot_core::diff::ScanDiff;
use vulnpilot_core::nuclei::{self, NucleiOptions};
use vulnpilot_core::pipeline::{self, ScanRequest};
use vulnpilot_core::feeds::{FeedClient, FeedConfig};
use vulnpilot_core::model::Severity;
use vulnpilot_core::ownership::{self, TokenStore};
use vulnpilot_core::paths;
use vulnpilot_core::render;
use vulnpilot_core::report::ScanReport;
use vulnpilot_core::scanner::new_stop_flag;
use vulnpilot_core::schedule;
use vulnpilot_core::scope::Scope;
use vulnpilot_core::scoring;
use vulnpilot_core::store::Store;
use vulnpilot_core::sync;

#[derive(Parser)]
#[command(name = "vulnpilot-cli", version, about = "Defensive external vulnerability scanner (detect and advise; never exploits)")]
struct Cli {
    /// Path to scope.yaml
    #[arg(long, global = true, default_value = "scope.yaml")]
    scope: PathBuf,

    /// Scan history database (default: <config dir>/vulnpilot.db)
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    /// Tor mode: send ALL traffic (scans, recon, feeds, alerts, DNS) through Tor, using the Tor built into VulnPilot.
    /// Nothing is ever sent directly: if Tor cannot connect, the command stops.
    #[arg(long, global = true)]
    tor: bool,

    /// Tor mode through a Tor you already run, e.g. 127.0.0.1:9050 (or 127.0.0.1:9150 for Tor Browser). Loopback only.
    #[arg(long, global = true, value_name = "ADDR", conflicts_with = "tor")]
    tor_socks: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum ToolsAction {
    /// List the registered external tools, which are installed, and which need --active
    List,
    /// Run one tool against one in-scope host
    Run {
        /// Tool id: subfinder, dnsx, httpx, tlsx, whatweb, wafw00f, katana, screenshot, naabu, nmap, ffuf, feroxbuster, dalfox, nikto, testssl, sqlmap
        tool: String,
        /// Host as written in scope.yaml
        host: String,
        /// Enable active tools (port scans, injection probes). The host also needs active_ok: true.
        #[arg(long)]
        active: bool,
        /// Kill the tool after this many seconds (default 300)
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Run gitleaks, trivy or grype on a folder of your own code. No host, no network target; trivy and grype
    /// download a vulnerability database, so they are refused in Tor mode.
    Local {
        /// gitleaks | trivy | grype
        tool: String,
        /// Project folder
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum TrafficAction {
    /// Create the VulnPilot certificate for the current scope (name-constrained to it)
    Setup {
        /// Also ask macOS to trust it (macOS shows its own password prompt)
        #[arg(long)]
        trust: bool,
    },
    /// Capture until Ctrl-C, printing each recorded request; findings are saved when you stop
    Run {
        #[arg(long)]
        port: Option<u16>,
    },
    /// Analyse a HAR file saved from your browser's DevTools, offline: scope-filtered, redacted, checked
    Import {
        /// Path to the .har file
        file: PathBuf,
        /// Print the findings as JSON
        #[arg(long)]
        json: bool,
    },
    /// Untrust and delete the certificate and delete every capture
    Remove,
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
        /// Do not run Nuclei even if it is installed
        #[arg(long)]
        no_nuclei: bool,
        /// Nuclei templates directory (default: ~/nuclei-templates)
        #[arg(long)]
        nuclei_templates: Option<PathBuf>,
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
    /// Read-only capture of your own browsing of in-scope sites (decrypts only in-scope HTTPS; never edits traffic)
    Traffic {
        #[command(subcommand)]
        action: TrafficAction,
    },
    /// Domain-registration expiry via RDAP. NOTE: this contacts a public registry server, the one deliberate
    /// out-of-scope request — opt-in only, for a host in your scope file, Tor-aware and audit-logged.
    Rdap {
        /// Host as written in scope.yaml (its registrable domain is looked up)
        host: String,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Public-record lookups for a host: certificate-transparency logs (crt.sh), Wayback Machine, Common Crawl.
    /// NOTE: contacts those third-party archives, not your servers (like `rdap`, a deliberate out-of-scope
    /// request): opt-in only, for a host in your scope file, Tor-aware and audit-logged. Nothing it finds is contacted.
    Intel {
        /// Host as written in scope.yaml
        host: String,
        /// Comma-separated subset of: ct, wayback, commoncrawl (default: all)
        #[arg(long, value_delimiter = ',')]
        sources: Vec<String>,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Offline scan of a local directory for committed secrets and risky Docker / IaC configuration.
    /// Reads files only; no network, no scope. Exits non-zero if anything is found.
    Code {
        /// Directory to scan (default: current directory)
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Run an external security tool (nmap, httpx, dalfox, sqlmap, …) against one in-scope host, under the
    /// usual gates: ownership proven, in scope, active tools need --active + active_ok, Tor off, audit-logged.
    Tools {
        #[command(subcommand)]
        action: ToolsAction,
    },
    /// Write a CycloneDX 1.5 SBOM (JSON) for a project, from its lockfiles. Offline: reads your files only.
    /// If the project has been audited, its known vulnerabilities are attached.
    Sbom {
        /// Project directory
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Output file (default: <project>.cdx.json in the current directory; `-` prints to stdout)
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// Leave out vulnerabilities from the latest audit
        #[arg(long)]
        no_vulns: bool,
    },
    /// Read-only recon of an in-scope host: DNS records, HTTP fingerprint and redirect chain,
    /// robots/sitemap/security.txt, advertised methods. Same scope, ownership, rate limit and audit log as a scan.
    Recon {
        host: String,
        /// Comma-separated subset of: dns,http,tls,headers,page,files,methods,email,apispec,takeover,js,cors,favicon,stack (default: all).
        #[arg(long, value_delimiter = ',')]
        tools: Vec<String>,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Detect the technology stack of in-scope sites (servers, languages, CMS, libraries, edge, email), with the
    /// proof for each detection, end-of-life and CVE status, and what changed since the last run. Reads only the
    /// home response and the host's own DNS: no extra requests. Custom rules: <config dir>/stack-rules.yaml.
    Stack {
        /// A host from the scope file (omit with --all or --show)
        host: Option<String>,
        /// Detect every host in the scope file
        #[arg(long)]
        all: bool,
        /// Do not touch the network: print the last stored result for every site
        #[arg(long)]
        show: bool,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
        /// Also write a CycloneDX SBOM of the detected web components to this file
        #[arg(long)]
        sbom: Option<PathBuf>,
    },
    /// Mirror an in-scope website (text files only, GET only, never leaving the host) and check the packages it
    /// ships: library banners, CDN urls, source maps and exposed manifests, audited against OSV.
    Crawl {
        /// A host from the scope file
        host: String,
        #[arg(long, default_value_t = 60)]
        max_pages: usize,
        #[arg(long, default_value_t = 3)]
        depth: usize,
        /// Do not read source maps
        #[arg(long)]
        no_maps: bool,
        /// Do not probe /package.json, /composer.lock and similar manifests
        #[arg(long)]
        no_manifests: bool,
        /// Crawl and list packages, but do not look them up in OSV
        #[arg(long)]
        no_audit: bool,
        /// Use only cached vulnerability data
        #[arg(long)]
        offline: bool,
        /// Where to save the mirror (default: <config dir>/crawl/<host>)
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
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

/// Switch Tor mode on before anything can send a request. The guard keeps the embedded Tor alive until exit.
async fn setup_tor(cli: &Cli) -> Result<Option<vulnpilot_core::tor::EmbeddedTor>> {
    use vulnpilot_core::tor;
    if let Some(addr) = &cli.tor_socks {
        tor::set_state(tor::State::Tor(tor::external_route(addr)?));
        eprintln!("Tor mode: all traffic goes through your Tor at {addr}");
        return Ok(None);
    }
    if !cli.tor {
        return Ok(None);
    }
    // fail closed while connecting
    tor::set_state(tor::State::Blocked("connecting".into()));
    eprintln!("Tor mode: starting the built-in Tor (first start can take a minute) ...");
    let (tx, mut rx) = tokio::sync::watch::channel((0.0f32, String::new()));
    let node = tor::EmbeddedTor::start(&paths::config_dir().join("tor"), move |f, m| {
        let _ = tx.send((f, m));
    })
    .await?;
    let mut last = -1.0f32;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(240);
    loop {
        match tokio::time::timeout_at(deadline, rx.changed()).await {
            Err(_) => {
                tor::set_state(tor::State::Blocked("timed out".into()));
                bail!("Tor did not connect within 4 minutes (is outbound Tor traffic blocked on this network?). Nothing was sent");
            }
            Ok(Err(_)) => bail!("Tor stopped unexpectedly"),
            Ok(Ok(())) => {}
        }
        let (f, m) = rx.borrow().clone();
        if f < 0.0 {
            tor::set_state(tor::State::Blocked(m.clone()));
            bail!("{m}");
        }
        if f - last >= 0.1 || f >= 1.0 {
            eprintln!("  {m}");
            last = f;
        }
        if f >= 1.0 {
            break;
        }
    }
    tor::set_state(tor::State::Tor(node.route()));
    eprintln!("Tor mode: connected. Every request now goes through Tor.");
    Ok(Some(node))
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let _tor = setup_tor(&cli).await?;
    let db_path = cli.db.clone().unwrap_or_else(paths::db_path);
    match cli.command {
        Command::Verify { host } => verify(&Scope::load(&cli.scope)?, &host).await,
        Command::Traffic { action } => traffic_cmd(&cli.scope, &db_path, action).await,
        Command::Rdap { host, json } => rdap_cmd(Scope::load(&cli.scope)?, host, json).await,
        Command::Code { path, json } => code_cmd(path, json),
        Command::Intel { host, sources, json } => intel_cmd(Scope::load(&cli.scope)?, host, sources, json).await,
        Command::Sbom { path, out, no_vulns } => sbom_cmd(&db_path, path, out, no_vulns),
        Command::Tools { action } => tools_cmd(Scope::load(&cli.scope)?, action).await,
        Command::Stack { host, all, show, json, sbom } => stack_cmd(Scope::load(&cli.scope)?, &db_path, host, all, show, json, sbom).await,
        Command::Crawl { host, max_pages, depth, no_maps, no_manifests, no_audit, offline, out, json } => {
            crawl_cmd(Scope::load(&cli.scope)?, &db_path, host, max_pages, depth, !no_maps, !no_manifests, !no_audit, offline, out, json).await
        }
        Command::Recon { host, tools, json } => recon_cmd(Scope::load(&cli.scope)?, host, tools, json).await,
        Command::Scan { all, host, active, report, threat_data, out, audit_log, system_proxy, no_alert, no_nuclei, nuclei_templates } => {
            let scope = Scope::load(&cli.scope)?;
            scan(scope, ScanArgs { all, host, active, report, threat_data, out, audit_log, system_proxy, no_alert, no_nuclei, nuclei_templates, db_path }).await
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

    match vulnpilot_core::tor::resolver() {
        Ok(resolver) => match ownership::verify_host(resolver.as_ref(), entry.hostname(), &token).await {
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

async fn traffic_cmd(scope_path: &std::path::Path, db_path: &std::path::Path, action: TrafficAction) -> Result<ExitCode> {
    use vulnpilot_core::traffic::manager::{TrafficManager, TrafficSettings};
    let m = TrafficManager::new(&paths::config_dir(), db_path, &paths::audit_log_path())?;
    match action {
        TrafficAction::Setup { trust } => {
            let scope = Scope::load(scope_path)?;
            let st = m.create_ca(&scope)?;
            println!("Created {} for: {}", st.common_name.unwrap_or_default(), st.names.join(", "));
            println!("  file        {}", st.path);
            println!("  sha-256     {}", st.fingerprint.unwrap_or_default());
            if trust {
                m.trust_ca()?;
                println!("Trusted on this Mac.");
            } else {
                println!("Trust it with --trust (macOS), or import the file into your browser's certificate settings.");
            }
        }
        TrafficAction::Run { port } => {
            let scope = Scope::load(scope_path)?;
            if let Some(p) = port {
                m.set_settings(TrafficSettings { port: p, ..m.settings() })?;
            }
            let addr = m
                .start(
                    &scope,
                    Some(Arc::new(|e: vulnpilot_core::traffic::EntrySummary| {
                        let issues = if e.issues > 0 { format!("  [{} issue(s)]", e.issues) } else { String::new() };
                        println!("{:<7} {} {}{}{}", e.method, e.status, e.site, e.path.chars().filter(|c| !c.is_control()).collect::<String>(), issues);
                    })),
                )
                .await?;
            eprintln!("Capturing on {addr} (HTTP and HTTPS proxy). Only in-scope sites are recorded. Ctrl-C to stop.");
            tokio::signal::ctrl_c().await.ok();
            match m.stop(&scope)? {
                Some(s) => eprintln!("Stopped. Saved to Findings: {} open, {} new, {} fixed across {} site(s).", s.open, s.new, s.resolved, s.sites),
                None => eprintln!("Stopped. Nothing in scope was recorded."),
            }
        }
        TrafficAction::Import { file, json } => {
            let scope = Scope::load(scope_path)?;
            let har = std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            let entries = vulnpilot_core::traffic::har::import(&har, &scope)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                let issues: usize = entries.iter().map(|e| e.issues.len()).sum();
                println!("imported {} in-scope exchange(s) (out-of-scope requests dropped); {} issue(s) found", entries.len(), issues);
                for e in &entries {
                    for i in &e.issues {
                        println!("  [{}] {} {}{} — {}", i.severity.label(), e.method, e.site(), e.path, i.title);
                    }
                }
            }
            return Ok(if entries.iter().any(|e| !e.issues.is_empty()) { ExitCode::from(2) } else { ExitCode::SUCCESS });
        }
        TrafficAction::Remove => {
            m.remove_all()?;
            println!("Certificate untrusted and deleted; captures deleted.");
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn rdap_cmd(scope: Scope, host: String, json: bool) -> Result<ExitCode> {
    // tie the lookup to a host you have put in scope, even though the request goes to the registry
    scope.find_host(&host).with_context(|| format!("{host} is not in the scope file: add it before looking up its registration"))?;
    let audit = vulnpilot_core::audit::AuditLog::open(Some(&paths::audit_log_path()))?;
    let info = vulnpilot_core::rdap::lookup(&host, &audit).await?;
    let findings = vulnpilot_core::rdap::findings(&host, &info);
    if json {
        println!("{}", serde_json::to_string_pretty(&info)?);
    } else {
        println!("domain       {}", info.domain);
        println!("registrar    {}", info.registrar.as_deref().unwrap_or("—"));
        println!("registered   {}", info.registered.as_deref().unwrap_or("—"));
        println!("expires      {}{}", info.expires.as_deref().unwrap_or("—"), info.days_left.map(|d| format!("  ({d} day(s) left)")).unwrap_or_default());
        if !info.statuses.is_empty() {
            println!("status       {}", info.statuses.join(", "));
        }
        for f in &findings {
            println!("  [{}] {}", f.severity.label(), f.title);
        }
    }
    Ok(if findings.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(2) })
}

fn code_cmd(path: PathBuf, json: bool) -> Result<ExitCode> {
    let report = vulnpilot_core::codescan::scan_dir(&path).with_context(|| format!("scanning {}", path.display()))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("code scan: {} ({} file(s) read)", report.root, report.files_scanned);
        for n in &report.notes {
            println!("  note: {n}");
        }
        if report.findings.is_empty() {
            println!("no secrets or risky configuration found");
        } else {
            println!("{} finding(s):", report.findings.len());
            for f in &report.findings {
                println!("  [{}] {} — {}", f.severity.label(), f.endpoint, f.title);
            }
        }
    }
    Ok(if report.findings.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(2) })
}

fn sbom_cmd(db: &Path, path: PathBuf, out: Option<PathBuf>, no_vulns: bool) -> Result<ExitCode> {
    let store = if no_vulns { None } else { Store::open(db).ok() };
    let (label, bom, n) = vulnpilot_core::sbom::for_path(&path, store.as_ref()).with_context(|| format!("reading {}", path.display()))?;
    let text = serde_json::to_string_pretty(&bom)?;
    let vulns = bom["vulnerabilities"].as_array().map(Vec::len).unwrap_or(0);
    match out.as_deref() {
        Some(p) if p == Path::new("-") => println!("{text}"),
        o => {
            let file = o.map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(format!("{label}.cdx.json")));
            std::fs::write(&file, text).with_context(|| format!("writing {}", file.display()))?;
            eprintln!("wrote {} ({n} components, {vulns} vulnerabilities)", file.display());
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn tools_cmd(scope: Scope, action: ToolsAction) -> Result<ExitCode> {
    use vulnpilot_core::tools;
    match action {
        ToolsAction::List => {
            println!("{:<13} {:<8} {:<10} summary", "tool", "state", "intensity");
            for t in tools::TOOLS {
                let state = if t.via_scan { "in-scan" } else if tools::installed(t.bin) { "ready" } else { "missing" };
                println!("{:<13} {:<8} {:<10} {}", t.id, state, format!("{:?}", t.intensity).to_lowercase(), t.summary);
            }
            println!("\nactive tools (port scans, injection probes) need --active and active_ok: true on the host.");
            Ok(ExitCode::SUCCESS)
        }
        ToolsAction::Run { tool, host, active, timeout, json } => {
            let outcome = vulnpilot_core::pipeline::run_tool(vulnpilot_core::pipeline::ToolRequest {
                scope,
                host: host.clone(),
                tool: tool.clone(),
                active,
                audit_log: paths::audit_log_path(),
                token_path: token_path(),
                timeout: std::time::Duration::from_secs(timeout),
                resolver: None,
            })
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                println!("$ {}", outcome.command);
                println!("{} in {} ms{}\n", if outcome.exit_ok { "finished" } else if outcome.timed_out { "timed out" } else { "exited non-zero" }, outcome.duration_ms, outcome.note.as_deref().map(|n| format!(" — {n}")).unwrap_or_default());
                if !outcome.findings.is_empty() {
                    println!("findings ({}):", outcome.findings.len());
                    for f in &outcome.findings {
                        println!("  [{}] {} — {}", f.severity.label(), f.location(), f.title);
                    }
                }
                if !outcome.facts.is_empty() {
                    println!("\nfacts ({}):", outcome.facts.len());
                    for fact in outcome.facts.iter().take(60) {
                        println!("  {fact}");
                    }
                }
                if outcome.findings.is_empty() && outcome.facts.is_empty() {
                    println!("(no findings or facts)");
                }
            }
            Ok(if outcome.findings.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(2) })
        }
        ToolsAction::Local { tool, path, timeout, json } => {
            let t = tools::local_by_id(&tool).with_context(|| format!("unknown local tool `{tool}` (use gitleaks, trivy or grype)"))?;
            let opts = tools::RunOptions { audit_log: Some(paths::audit_log_path()), timeout: std::time::Duration::from_secs(timeout), ..Default::default() };
            let outcome = tools::run_local(t, &path, vulnpilot_core::tor::is_on(), &opts).await.map_err(|r| anyhow::anyhow!("{r}"))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                println!("$ {}", outcome.command);
                println!("{} in {} ms{}", if outcome.exit_ok { "finished" } else if outcome.timed_out { "timed out" } else { "exited non-zero" }, outcome.duration_ms, outcome.note.as_deref().map(|n| format!(" — {n}")).unwrap_or_default());
                for f in &outcome.findings {
                    println!("  [{}] {} — {}", f.severity.label(), f.location(), f.title);
                }
                for fact in &outcome.facts {
                    println!("  {fact}");
                }
            }
            Ok(if outcome.findings.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(2) })
        }
    }
}

async fn intel_cmd(scope: Scope, host: String, sources: Vec<String>, json: bool) -> Result<ExitCode> {
    use vulnpilot_core::intel::{self, Source};
    let entry = scope.find_host(&host).cloned().with_context(|| format!("{host} is not in the scope file: add it before looking up public records"))?;
    let sources: Vec<Source> = if sources.is_empty() {
        Source::ALL.to_vec()
    } else {
        sources.iter().map(|s| Source::parse(s).with_context(|| format!("unknown source `{s}` (use ct, wayback, commoncrawl)"))).collect::<Result<_>>()?
    };
    let audit = vulnpilot_core::audit::AuditLog::open(Some(&paths::audit_log_path()))?;
    let rep = intel::run(&scope, &entry, &sources, &audit).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!("public records for {} (domain {})", rep.host, rep.domain);
        for s in &rep.sources {
            match &s.error {
                None => println!("  ok   {:<34} {} entries", s.label, s.count),
                Some(e) => println!("  FAIL {:<34} {e}", s.label),
            }
        }
        if !rep.unscoped.is_empty() {
            println!("\nnames in CT logs that are not in your scope file ({}):", rep.unscoped.len());
            for n in rep.unscoped.iter().take(60) {
                println!("  {n}");
            }
        }
        let hot: Vec<_> = rep.urls.iter().filter(|u| u.why.is_some()).collect();
        if !hot.is_empty() {
            println!("\narchived URLs that look sensitive ({}):", hot.len());
            for u in hot.iter().take(40) {
                println!("  {} — {}", u.url, u.why.as_deref().unwrap_or(""));
            }
        }
        println!("\n{} finding(s). Nothing listed above was contacted.", rep.findings.len());
        for f in &rep.findings {
            println!("  [{}] {}", f.severity.label(), f.title);
        }
    }
    Ok(if rep.findings.iter().any(|f| f.severity >= vulnpilot_core::Severity::Low) { ExitCode::from(2) } else { ExitCode::SUCCESS })
}

async fn recon_cmd(scope: Scope, host: String, tools: Vec<String>, json: bool) -> Result<ExitCode> {
    use vulnpilot_core::recon::Tool;
    let tools: Vec<Tool> = if tools.is_empty() {
        Tool::ALL.to_vec()
    } else {
        tools.iter().map(|t| Tool::parse(t).with_context(|| format!("unknown recon tool `{t}` (use dns, http, tls, headers, page, files, methods, email, apispec, takeover, js, cors, favicon, stack)"))).collect::<Result<_>>()?
    };
    let stop = new_stop_flag();
    {
        let stop = stop.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                stop.store(true, Ordering::Relaxed);
            }
        });
    }
    let report = vulnpilot_core::pipeline::run_recon(vulnpilot_core::pipeline::ReconRequest {
        scope,
        host,
        tools,
        audit_log: paths::audit_log_path(),
        token_path: token_path(),
        system_proxy: false,
        stop,
        script_baseline: Some(paths::config_dir().join("script-baseline.json")),
        resolver: None,
    })
    .await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", vulnpilot_core::recon::to_text(&report));
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
async fn crawl_cmd(scope: Scope, db: &Path, host: String, max_pages: usize, depth: usize, maps: bool, manifests: bool, audit: bool, offline: bool, out: Option<PathBuf>, json: bool) -> Result<ExitCode> {
    let stop = new_stop_flag();
    {
        let stop = stop.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                stop.store(true, Ordering::Relaxed);
            }
        });
    }
    let safe: String = host.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect();
    let mirror = out.unwrap_or_else(|| paths::config_dir().join("crawl").join(safe));
    let o = vulnpilot_core::pipeline::run_crawl(vulnpilot_core::pipeline::CrawlRequest {
        scope,
        host,
        options: vulnpilot_core::crawl::CrawlOptions { max_pages, max_depth: depth, fetch_maps: maps, probe_manifests: manifests, mirror_dir: Some(mirror), ..Default::default() },
        audit_log: paths::audit_log_path(),
        token_path: token_path(),
        stop,
        resolver: None,
        audit: audit.then(|| vulnpilot_core::pipeline::CrawlAudit { db_path: db.to_path_buf(), config_dir: paths::config_dir(), offline }),
    })
    .await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&o)?);
    } else {
        print!("{}", vulnpilot_core::crawl::to_text(&o.report));
        match o.audit_scan_id {
            Some(id) => println!("  audit      saved as scan #{id}: {} vulnerable package(s), {} known-exploited. See: vulnpilot-cli report {id}", o.vulnerable, o.kev),
            None if audit => println!("  audit      skipped"),
            None => {}
        }
        for n in &o.audit_notes {
            println!("  audit note: {n}");
        }
    }
    Ok(if o.vulnerable > 0 { ExitCode::from(2) } else { ExitCode::SUCCESS })
}

async fn stack_cmd(scope: Scope, db: &Path, host: Option<String>, all: bool, show: bool, json: bool, sbom: Option<PathBuf>) -> Result<ExitCode> {
    let store_path = paths::config_dir().join("stack.json");
    let mut reports: Vec<vulnpilot_core::stack::StackReport> = Vec::new();
    if show {
        reports = vulnpilot_core::stack::StackStore::load(&store_path).latest.into_values().collect();
        if let Some(h) = &host {
            reports.retain(|r| &r.host == h);
        }
    } else {
        let hosts: Vec<String> = match (&host, all) {
            (Some(h), _) => vec![h.clone()],
            (None, true) => scope.hosts.iter().map(|h| h.host.clone()).collect(),
            (None, false) => bail!("choose a host, or --all, or --show"),
        };
        let stop = new_stop_flag();
        for h in hosts {
            let r = vulnpilot_core::pipeline::run_recon(vulnpilot_core::pipeline::ReconRequest {
                scope: scope.clone(),
                host: h.clone(),
                tools: vec![vulnpilot_core::recon::Tool::Stack],
                audit_log: paths::audit_log_path(),
                token_path: token_path(),
                system_proxy: false,
                stop: stop.clone(),
                script_baseline: None,
                resolver: None,
            })
            .await;
            match r {
                Ok(mut rep) => {
                    vulnpilot_core::pipeline::finish_recon(&mut rep, &paths::config_dir(), db);
                    if let Some(st) = rep.stack {
                        reports.push(st);
                    }
                }
                Err(e) => eprintln!("{h}: {e:#}"),
            }
        }
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&reports)?);
    } else if reports.is_empty() {
        println!("nothing detected or stored yet. Run: vulnpilot-cli stack --all");
    } else {
        for r in &reports {
            println!("{}", vulnpilot_core::stack::to_text(r));
        }
    }
    if let Some(out) = sbom {
        let bom = vulnpilot_core::sbom::build_sites(&reports, time::OffsetDateTime::now_utc());
        std::fs::write(&out, serde_json::to_string_pretty(&bom)?).with_context(|| format!("writing {}", out.display()))?;
        eprintln!("wrote {} ({} components)", out.display(), bom["components"].as_array().map(Vec::len).unwrap_or(0));
    }
    Ok(ExitCode::SUCCESS)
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
    no_nuclei: bool,
    nuclei_templates: Option<PathBuf>,
    db_path: PathBuf,
}

async fn scan(scope: Scope, a: ScanArgs) -> Result<ExitCode> {
    if !a.all && a.host.is_none() {
        bail!("choose what to scan: --all or --host <HOST>");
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
    let nuclei = (!a.no_nuclei).then(|| NucleiOptions { templates_dir: a.nuclei_templates.clone(), ..Default::default() });
    let req = ScanRequest {
        scope: scope.clone(),
        hosts: a.host.into_iter().collect(),
        active: a.active,
        nuclei,
        db_path: a.db_path.clone(),
        audit_log: audit_path.clone(),
        threat_path: a.threat_data.unwrap_or_else(|| paths::config_dir().join("threat-data.json")),
        token_path: token_path(),
        system_proxy: a.system_proxy,
        stop: stop.clone(),
    };
    let progress: vulnpilot_core::scanner::Progress = Arc::new(|e| {
        use vulnpilot_core::scanner::ScanEvent::*;
        match e {
            HostStarted { host } => eprintln!("scanning {host} ..."),
            NucleiStarted { tier, targets } => eprintln!("nuclei ({tier}) on {targets} host(s): every request goes through the scope proxy ..."),
            NucleiSkipped { reason } => eprintln!("nuclei skipped: {reason}"),
            _ => {}
        }
    });
    let mut outcome = pipeline::run_scan(req, Some(progress)).await?;
    for s in &outcome.report.skipped {
        eprintln!("skipped {}: {}", s.host, s.reason);
    }
    if let Some(e) = &outcome.history_error {
        eprintln!("WARNING: {e}");
    }
    if let Some(id) = outcome.scan_id {
        println!("history: recorded as scan #{id} ({})", a.db_path.display());
    } else if outcome.report.hosts.is_empty() {
        eprintln!("nothing was scanned, so nothing was recorded in history");
    }

    print_summary(&outcome.report);
    if let Some(d) = &outcome.diff {
        print_diff(d);
    }

    let stamp = outcome.report.started_at.format(&Rfc3339).unwrap_or_default().replace(':', "-");
    write_reports(&outcome.report, &a.report, &a.out, &stamp)?;
    println!("audit log: {}", audit_path.display());

    if !a.no_alert {
        if let (Some(d), Ok(mut store)) = (&outcome.diff, Store::open(&a.db_path)) {
            send_scan_alerts(&outcome.report, d, Some(&mut store)).await;
        }
    }
    let rep = std::mem::replace(&mut outcome.report, ScanReport::new("passive", vulnpilot_core::scanner::now(), vec![], vec![]));
    Ok(exit_for(&rep, outcome.incomplete))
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

async fn audit(db: &Path, a: AuditArgs) -> Result<ExitCode> {
    let settings = AuditSettings::load(&paths::config_file())?;
    let dirs = if a.paths.is_empty() { settings.paths.clone() } else { a.paths.clone() };
    if dirs.is_empty() {
        bail!("no project to audit: pass --path <dir> (repeatable) or set `audit_paths:` in {}", paths::config_file().display());
    }
    let check_outdated = settings.check_outdated && !a.no_outdated;
    if !a.offline {
        eprintln!("asking OSV about package versions (sends ecosystem, name and version only){}", if check_outdated { " and public registries about package names" } else { "" });
    }
    let res = pipeline::run_audit(
        pipeline::AuditRequest {
            paths: dirs,
            db_path: db.to_path_buf(),
            audit_log: paths::audit_log_path(),
            offline: a.offline,
            refresh: a.refresh,
            check_outdated,
            cache_ttl_secs: settings.cache_ttl_hours as i64 * 3600,
        },
        &paths::config_dir(),
        |label, pkgs, files| eprintln!("auditing {label}: {pkgs} package(s) from {files} file(s)"),
    )
    .await?;

    println!("history: recorded as scan #{} ({})", res.scan_id, db.display());
    print_summary(&res.report);
    for n in &res.notes {
        println!("note: {n}");
    }
    print_diff(&res.diff);

    let stamp = res.report.started_at.format(&Rfc3339).unwrap_or_default().replace(':', "-");
    write_reports(&res.report, &a.report, &a.out, &format!("{stamp}-audit"))?;

    if !a.no_alert {
        if let Ok(mut store) = open_store(db) {
            send_scan_alerts(&res.report, &res.diff, Some(&mut store)).await;
        }
    }
    let incomplete = res.unchecked > 0 || res.report.hosts.iter().any(|h| !h.reachable || !h.errors.is_empty());
    Ok(exit_for(&res.report, incomplete))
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
    let nopts = NucleiOptions::default();
    if vulnpilot_core::tor::is_on() {
        // the nuclei binary downloads templates by itself, outside our proxy: never do that in Tor mode
        println!("Nuclei templates not updated: Tor mode is on and the nuclei downloader would connect directly. Run `sync` without --tor to update them.");
    } else if nuclei::find_binary(&nopts).is_none() {
        println!("Nuclei skipped: not installed. To get broad template coverage, {}", nuclei::INSTALL_HINT);
    } else {
        match nuclei::update_templates(&nopts).await {
            Ok(msg) => println!("Nuclei ok: templates updated ({msg})"),
            Err(e) => {
                failed = true;
                eprintln!("Nuclei FAILED: {e:#}");
            }
        }
    }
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
        if !h.manual_review.is_empty() {
            let areas: Vec<&str> = h.manual_review.iter().map(|i| i.area.split(" (").next().unwrap_or(&i.area)).collect();
            println!("  manual review (what a scanner cannot find): {}", areas.join("; "));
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
