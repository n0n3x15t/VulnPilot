//! `vulnpilot-cli`: headless runner (launchd calls this). Phase 0: `scan` and `verify`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use time::format_description::well_known::Rfc3339;

use vulnpilot_core::client::{ClientOptions, ScopedClient};
use vulnpilot_core::model::Severity;
use vulnpilot_core::ownership::{self, DnsResolver, TokenStore};
use vulnpilot_core::paths;
use vulnpilot_core::report::{ScanReport, Skipped};
use vulnpilot_core::scanner::{new_stop_flag, now, Scanner};
use vulnpilot_core::scope::{HostEntry, Scope};

#[derive(Parser)]
#[command(name = "vulnpilot-cli", version, about = "Defensive external vulnerability scanner (detect and advise; never exploits)")]
struct Cli {
    /// Path to scope.yaml
    #[arg(long, global = true, default_value = "scope.yaml")]
    scope: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan hosts from the scope file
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
        /// Report formats to write
        #[arg(long, value_delimiter = ',', default_value = "json")]
        report: Vec<ReportFormat>,
        /// Directory for reports
        #[arg(long, default_value = "reports")]
        out: PathBuf,
        /// Audit log file (default: ~/Library/Logs/vulnpilot/audit.log on macOS)
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Honor HTTP(S)_PROXY from the environment
        #[arg(long)]
        system_proxy: bool,
    },
    /// Print the DNS TXT record that proves you own a host, and check whether it is published
    Verify {
        host: String,
    },
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum ReportFormat {
    Json,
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
    let scope = Scope::load(&cli.scope)?;
    match cli.command {
        Command::Verify { host } => verify(&scope, &host).await,
        Command::Scan { all, host, active, report, out, audit_log, system_proxy } => {
            scan(scope, all, host, active, report, out, audit_log, system_proxy).await
        }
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

    match DnsResolver::system() {
        Ok(resolver) => {
            let v = ownership::verify_host(&resolver, entry.hostname(), &token).await;
            match v {
                ownership::Verification::Verified { record } => {
                    println!("verified: found the token at {record}");
                    Ok(ExitCode::SUCCESS)
                }
                other => {
                    println!("not verified yet ({other:?}). DNS changes can take a while to propagate.");
                    Ok(ExitCode::from(1))
                }
            }
        }
        Err(e) => {
            println!("could not start a DNS resolver to check it now: {e}");
            Ok(ExitCode::from(1))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn scan(
    scope: Scope,
    all: bool,
    host: Option<String>,
    active: bool,
    report: Vec<ReportFormat>,
    out: PathBuf,
    audit_log: Option<PathBuf>,
    system_proxy: bool,
) -> Result<ExitCode> {
    // Pick targets. Anything named on the command line must already be in scope.
    let targets: Vec<HostEntry> = match (all, host) {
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
        let resolver = DnsResolver::system().context("cannot start DNS resolver for ownership checks")?;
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

    let audit_path = audit_log.unwrap_or_else(paths::audit_log_path);
    let client = ScopedClient::new(
        scope,
        ClientOptions {
            audit_log: Some(audit_path.clone()),
            stop: stop.clone(),
            active_enabled: active,
            system_proxy,
            ..Default::default()
        },
    )?;
    let scanner = Scanner::new(client, active);

    let started = now();
    let mut results = Vec::new();
    for h in &runnable {
        eprintln!("scanning {} ...", h.host);
        results.push(scanner.scan_host(h).await);
        if stop.load(Ordering::Relaxed) {
            break;
        }
    }

    let mode = if active { "active" } else { "passive" };
    let rep = ScanReport::new(mode, started, results, skipped);

    print_summary(&rep);

    std::fs::create_dir_all(&out)?;
    let stamp = rep.started_at.format(&Rfc3339).unwrap_or_default().replace(':', "-");
    for f in &report {
        match f {
            ReportFormat::Json => {
                let path = out.join(format!("vulnpilot-scan-{stamp}.json"));
                rep.write_json(&path)?;
                println!("report: {}", path.display());
            }
        }
    }
    println!("audit log: {}", audit_path.display());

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

fn print_summary(rep: &ScanReport) {
    println!();
    for h in &rep.hosts {
        println!("{}", h.host);
        if !h.reachable {
            println!("  UNREACHABLE: {}", h.errors.join("; "));
            continue;
        }
        let mut fs: Vec<_> = h.findings.iter().collect();
        fs.sort_by_key(|f| std::cmp::Reverse(f.severity));
        if fs.is_empty() && h.errors.is_empty() {
            println!("  no findings");
        }
        for f in fs {
            println!("  [{:<8}] {}  {}", f.severity.label(), f.title, f.endpoint);
        }
        for s in &h.skipped_checks {
            println!("  skipped: {s}");
        }
        for e in &h.errors {
            println!("  incomplete: {e}");
        }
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
