//! External security tools (nmap, nuclei, sqlmap, dalfox, …) run as separate processes, under the same
//! safety gates as everything else in VulnPilot. This module is the choke point: nothing spawns a security
//! tool except through [`run`], and [`run`] cannot be called without proof the gates were cleared.
//!
//! The gates, in order (a failure at any one is a [`Refusal`], never a silent run):
//!  1. **Ownership proven.** A tool only runs against a host whose DNS ownership was verified. Enforced by the
//!     type system: [`run`] needs an [`Authorized`] token, and the only ways to mint one are
//!     [`Authorized::proven`] (from a verified [`ownership::Verification`]) or
//!     [`Authorized::proof_not_required`] (only when the scope file turns the requirement off).
//!  2. **In scope.** The target must be a host in `scope.yaml`. Out-of-scope → refused.
//!  3. **Active opt-in.** A tool that sends attack payloads ([`Intensity::Active`]) runs only with the
//!     operator's `--active` **and** the host's `active_ok: true`. Passive tools need neither.
//!  4. **Tor.** External binaries do not honour VulnPilot's process-wide Tor switch, so to avoid leaking the
//!     real IP, **no external tool runs while Tor mode is on** (revisited later with per-tool SOCKS routing).
//!  5. **Installed.** The binary must be on `PATH`; otherwise a refusal with an install hint.
//!
//! Every run is written to the audit log (command + target, start and finish) and, where the tool supports
//! it, rate-limited from `scope.rate_limit_per_sec`. Targets are built from the scope entry, never from a
//! free-form string, so a tool cannot be pointed at an arbitrary host or IP. The most dangerous tool,
//! `sqlmap`, is pinned to detection only (`--level=1 --risk=1`, no stacked queries, no `--dump`/`--os-shell`).

use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::audit::AuditLog;
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::ownership::Verification;
use crate::scope::{HostEntry, Scope};

/// Passive tools send only what a browser would (GET/crawl/DNS/TLS). Active tools send attack payloads or
/// scan ports, so they need `--active` and a host opt-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Intensity {
    Passive,
    Active,
}

impl Intensity {
    pub fn tier(self) -> Tier {
        match self {
            Intensity::Passive => Tier::Passive,
            Intensity::Active => Tier::Active,
        }
    }
}

/// What a tool is for (groups the UI, and picks the target shape: a URL, a host:port, or a bare name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Reads/sends a URL (httpx, katana, whatweb, wafw00f, ffuf, feroxbuster, dalfox, nikto, sqlmap).
    Url,
    /// A bare host name (subfinder, dnsx).
    Host,
    /// host:port for a TLS/port tool (tlsx, nmap, naabu).
    HostPort,
}

/// One registered tool. `via_scan` tools (nuclei) are integrated into the scan pipeline instead, so they are
/// never spawned here un-proxied; [`run`] refuses them with a pointer to the scan.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ExtTool {
    pub id: &'static str,
    pub bin: &'static str,
    pub intensity: Intensity,
    pub kind: Kind,
    pub summary: &'static str,
    pub install: &'static str,
    /// Runs inside the scan through the scope proxy, not directly here.
    pub via_scan: bool,
}

pub const TOOLS: &[ExtTool] = &[
    // ---- passive: recon ------------------------------------------------------------------------------------
    ExtTool { id: "subfinder", bin: "subfinder", intensity: Intensity::Passive, kind: Kind::Host, via_scan: false,
        summary: "passive subdomain discovery from public sources", install: "brew install subfinder (or go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest)" },
    ExtTool { id: "dnsx", bin: "dnsx", intensity: Intensity::Passive, kind: Kind::Host, via_scan: false,
        summary: "DNS records (A/AAAA/CNAME/NS/MX/TXT) for the host", install: "brew install dnsx (or go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest)" },
    ExtTool { id: "httpx", bin: "httpx", intensity: Intensity::Passive, kind: Kind::Url, via_scan: false,
        summary: "HTTP probe: status, title, server, detected technologies", install: "brew install httpx (or go install github.com/projectdiscovery/httpx/cmd/httpx@latest)" },
    ExtTool { id: "tlsx", bin: "tlsx", intensity: Intensity::Passive, kind: Kind::HostPort, via_scan: false,
        summary: "TLS certificate and configuration details", install: "brew install tlsx (or go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest)" },
    ExtTool { id: "whatweb", bin: "whatweb", intensity: Intensity::Passive, kind: Kind::Url, via_scan: false,
        summary: "web technology fingerprint", install: "brew install whatweb (or apt install whatweb)" },
    ExtTool { id: "wafw00f", bin: "wafw00f", intensity: Intensity::Passive, kind: Kind::Url, via_scan: false,
        summary: "detect a WAF / CDN in front of the site", install: "pipx install wafw00f (or pip install wafw00f)" },
    ExtTool { id: "katana", bin: "katana", intensity: Intensity::Passive, kind: Kind::Url, via_scan: false,
        summary: "crawl the site (GET only) and list reachable URLs", install: "brew install katana (or go install github.com/projectdiscovery/katana/cmd/katana@latest)" },
    ExtTool { id: "screenshot", bin: "chromium", intensity: Intensity::Passive, kind: Kind::Url, via_scan: false,
        summary: "headless-browser screenshot; only this host can be reached (all other names fail to resolve)", install: "install Chromium or Google Chrome (brew install --cask chromium / apt install chromium)" },
    // ---- active: scanning ----------------------------------------------------------------------------------
    ExtTool { id: "naabu", bin: "naabu", intensity: Intensity::Active, kind: Kind::HostPort, via_scan: false,
        summary: "fast TCP connect port scan (top ports)", install: "brew install naabu (or go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest)" },
    ExtTool { id: "nmap", bin: "nmap", intensity: Intensity::Active, kind: Kind::HostPort, via_scan: false,
        summary: "TCP connect port scan with service/version detection", install: "brew install nmap (or apt install nmap)" },
    ExtTool { id: "ffuf", bin: "ffuf", intensity: Intensity::Active, kind: Kind::Url, via_scan: false,
        summary: "content discovery with a bounded wordlist", install: "brew install ffuf (or go install github.com/ffuf/ffuf/v2@latest)" },
    ExtTool { id: "feroxbuster", bin: "feroxbuster", intensity: Intensity::Active, kind: Kind::Url, via_scan: false,
        summary: "recursive content discovery with a bounded wordlist", install: "brew install feroxbuster" },
    ExtTool { id: "dalfox", bin: "dalfox", intensity: Intensity::Active, kind: Kind::Url, via_scan: false,
        summary: "reflected-XSS parameter analysis", install: "brew install dalfox (or go install github.com/hahwul/dalfox/v2@latest)" },
    ExtTool { id: "nikto", bin: "nikto", intensity: Intensity::Active, kind: Kind::Url, via_scan: false,
        summary: "web server misconfiguration and known-issue scan", install: "brew install nikto (or apt install nikto)" },
    ExtTool { id: "testssl", bin: "testssl.sh", intensity: Intensity::Active, kind: Kind::HostPort, via_scan: false,
        summary: "TLS protocols, ciphers and known attacks (Heartbleed, ROBOT, POODLE, …); sends many handshakes", install: "brew install testssl (or apt install testssl.sh)" },
    ExtTool { id: "sqlmap", bin: "sqlmap", intensity: Intensity::Active, kind: Kind::Url, via_scan: false,
        summary: "SQL-injection DETECTION only (level 1, risk 1, no data access)", install: "brew install sqlmap (or pip install sqlmap)" },
    // ---- integrated through the scan proxy -----------------------------------------------------------------
    ExtTool { id: "nuclei", bin: "nuclei", intensity: Intensity::Active, kind: Kind::Url, via_scan: true,
        summary: "template scanner — runs inside the scan, through the scope proxy", install: crate::nuclei::INSTALL_HINT },
];

pub fn by_id(id: &str) -> Option<&'static ExtTool> {
    TOOLS.iter().find(|t| t.id.eq_ignore_ascii_case(id))
}

/// Names a tool may be installed under (distros and Homebrew differ). Absolute paths are tried as given.
fn candidates(bin: &str) -> Vec<&str> {
    match bin {
        "testssl.sh" => vec!["testssl.sh", "testssl"],
        "chromium" => vec![
            "chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ],
        b => vec![b],
    }
}

/// Where the binary is, if it is on `PATH` (no execution, just a lookup).
pub fn resolve(bin: &str) -> Option<PathBuf> {
    candidates(bin).into_iter().find_map(which)
}

/// Is the binary on `PATH`?
pub fn installed(bin: &str) -> bool {
    resolve(bin).is_some()
}

fn which(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    if std::path::Path::new(bin).is_absolute() {
        return std::path::Path::new(bin).is_file().then(|| PathBuf::from(bin));
    }
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return Some(cand);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{bin}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

/// Why a tool will not run. Every one is reported to the operator; none is bypassable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "reason", content = "detail")]
pub enum Refusal {
    UnknownTool(String),
    NotInScope(String),
    NotInstalled(String),
    NeedsActive(String),
    TorMode,
    ViaScan(String),
    /// A local-folder tool was pointed at something that is not a readable directory.
    BadFolder(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::UnknownTool(id) => write!(f, "no such tool: {id}"),
            Refusal::NotInScope(h) => write!(f, "{h} is not in the scope file: refusing to touch it"),
            Refusal::NotInstalled(id) => {
                let hint = by_id(id).map(|t| t.install).unwrap_or("");
                write!(f, "{id} is not installed. {hint}")
            }
            Refusal::NeedsActive(h) => write!(
                f,
                "this tool sends active payloads: run with --active and set active_ok: true for {h} in the scope file"
            ),
            Refusal::TorMode => write!(f, "external tools are disabled in Tor mode (they would not route through Tor); turn Tor off to run them"),
            Refusal::BadFolder(p) => write!(f, "{p} is not a readable folder"),
            Refusal::ViaScan(id) => write!(f, "{id} runs inside the scan through the scope proxy — use `scan` (it is on by default; --no-nuclei turns it off)"),
        }
    }
}

/// Proof the ownership gate was cleared for the target. Only [`proven`](Authorized::proven) and
/// [`proof_not_required`](Authorized::proof_not_required) mint one, so [`run`] cannot be reached otherwise.
pub struct Authorized(());

impl Authorized {
    /// Mint only from a verified ownership check.
    pub fn proven(v: &Verification) -> Option<Authorized> {
        v.is_verified().then_some(Authorized(()))
    }
    /// For a scope file with `require_ownership_proof: false` (the operator has turned the gate off).
    pub fn proof_not_required() -> Authorized {
        Authorized(())
    }
}

/// Decide whether `tool` may run against `entry`, without running it. Pure; unit-tested.
pub fn gate(tool: &ExtTool, scope: &Scope, host: &str, active: bool, tor_on: bool) -> Result<(), Refusal> {
    let Some(entry) = scope.find_host(host) else {
        return Err(Refusal::NotInScope(host.to_string()));
    };
    if tool.via_scan {
        return Err(Refusal::ViaScan(tool.id.to_string()));
    }
    if tor_on {
        return Err(Refusal::TorMode);
    }
    if tool.intensity == Intensity::Active && !(active && entry.active_ok) {
        return Err(Refusal::NeedsActive(entry.hostname().to_string()));
    }
    if !installed(tool.bin) {
        return Err(Refusal::NotInstalled(tool.id.to_string()));
    }
    Ok(())
}

/// What a finished run produced.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Outcome {
    /// The exact command line (as recorded in the audit log).
    pub command: String,
    pub duration_ms: u64,
    pub exit_ok: bool,
    /// Timed out and was killed.
    pub timed_out: bool,
    /// Security issues, ready to merge into Findings.
    pub findings: Vec<Finding>,
    /// Recon facts (subdomains, open ports, technologies): informational, not findings.
    pub facts: Vec<String>,
    /// First lines of stderr when the tool errored, for the operator.
    pub note: Option<String>,
    /// Files the tool produced that are worth opening (a screenshot).
    pub artifacts: Vec<String>,
}

/// How a run is bounded. `timeout` kills a stuck tool; `rate` feeds each tool's own rate-limit flag.
#[derive(Debug, Clone)]
pub struct RunOptions {
    pub rate_per_sec: u32,
    pub audit_log: Option<PathBuf>,
    pub timeout: Duration,
    /// Where screenshots are kept (default: a `vulnpilot-shots` folder in the system temp dir).
    pub out_dir: Option<PathBuf>,
}

impl Default for RunOptions {
    fn default() -> Self {
        RunOptions { rate_per_sec: 10, audit_log: None, timeout: Duration::from_secs(300), out_dir: None }
    }
}

/// A small, bounded content-discovery wordlist. Deliberately short (common paths, not a brute-force list) so
/// `ffuf`/`feroxbuster` stay polite; the operator can point them at a bigger list themselves outside the tool.
pub const WORDLIST: &[&str] = &[
    "admin", "administrator", "login", "logout", "dashboard", "config", "config.json", "config.php", ".env",
    ".git/config", "backup", "backup.zip", "backup.sql", "db", "database", "api", "api/v1", "api/v2", "graphql",
    "swagger", "swagger.json", "openapi.json", "status", "health", "healthz", "metrics", "debug", "test",
    "staging", "dev", "old", "tmp", "uploads", "files", "static", "assets", "js", "css", "robots.txt",
    "sitemap.xml", "server-status", "phpinfo.php", ".well-known/security.txt", "wp-admin", "wp-login.php",
    "actuator", "actuator/health", "console", "manage", "internal", "private", "secret", ".DS_Store", "readme",
];

/// The target string handed to the tool, derived from the scope entry (never a free-form argument).
fn target(tool: &ExtTool, e: &HostEntry) -> String {
    match tool.kind {
        Kind::Url => e.base_url().to_string().trim_end_matches('/').to_string(),
        Kind::Host => e.hostname().to_string(),
        Kind::HostPort => format!("{}:{}", e.hostname(), e.port()),
    }
}

/// The argv for a tool. Centralised so every flag that bounds a tool is visible in one place.
/// Returns (args, stdin, wants_wordlist_file).
fn argv(tool: &ExtTool, e: &HostEntry, rate: u32) -> (Vec<String>, Option<String>, bool) {
    let t = target(tool, e);
    let rate_n = rate.max(1);
    let rate = rate_n.to_string();
    let s = |x: &str| x.to_string();
    match tool.id {
        "subfinder" => (vec![s("-silent"), s("-json"), s("-d"), e.hostname().into()], None, false),
        "dnsx" => (vec![s("-silent"), s("-json"), s("-a"), s("-aaaa"), s("-cname"), s("-ns"), s("-mx"), s("-txt"), s("-resp")], Some(e.hostname().into()), false),
        "httpx" => (vec![s("-silent"), s("-json"), s("-title"), s("-status-code"), s("-tech-detect"), s("-web-server"), s("-rl"), rate, s("-u"), t], None, false),
        "tlsx" => (vec![s("-silent"), s("-json"), s("-u"), t], None, false),
        "whatweb" => (vec![s("--quiet"), s("--log-json=-"), t], None, false),
        "wafw00f" => (vec![t, s("-a"), s("-o"), s("-"), s("-f"), s("json")], None, false),
        // crawl stays on this host (-fs fqdn, -crawl-scope), depth 2, GET only, rate-limited.
        "katana" => (vec![s("-silent"), s("-jsonl"), s("-depth"), s("2"), s("-field-scope"), s("fqdn"), s("-rate-limit"), rate, s("-timeout"), s("10"), s("-u"), t], None, false),
        // -sT = TCP connect (no raw packets / no root), -Pn skip host discovery, top 200 ports, version detect.
        "nmap" => (vec![s("-sT"), s("-Pn"), s("-sV"), s("--top-ports"), s("200"), s("--max-rate"), rate, s("-oG"), s("-"), e.hostname().into()], None, false),
        "naabu" => (vec![s("-silent"), s("-json"), s("-rate"), rate, s("-host"), e.hostname().into()], None, false),
        "ffuf" => (vec![s("-u"), format!("{t}/FUZZ"), s("-w"), s("@WORDLIST@"), s("-of"), s("json"), s("-o"), s("/dev/stdout"), s("-rate"), rate, s("-s"), s("-mc"), s("200,204,301,302,307,401,403,405,500")], None, true),
        "feroxbuster" => (vec![s("-u"), t, s("-w"), s("@WORDLIST@"), s("--json"), s("--silent"), s("-n"), s("--rate-limit"), rate, s("-k"), s("-q")], None, true),
        "dalfox" => (vec![s("url"), t, s("--format"), s("json"), s("--skip-bav"), s("--no-spinner"), s("--silence"), s("--delay"), delay_ms(rate_n)], None, false),
        "nikto" => (vec![s("-h"), t, s("-nointeractive"), s("-maxtime"), s("280s"), s("-Tuning"), s("123bde"), s("-ask"), s("no")], None, false),
        // sqlmap: DETECTION ONLY. level 1 / risk 1, techniques B(oolean)E(rror)U(nion)T(ime) — NO stacked
        // queries (S), no --dump, no --os-*. --batch answers prompts with safe defaults; nothing is modified.
        // TLS audit. Output goes to a JSON file (the human report on stdout is discarded). One IP only; a
        // 1 s pause between queries when the scope rate is 1/s or lower.
        "testssl" => {
            let mut a = vec![s("--jsonfile"), s("@OUTFILE@"), s("--quiet"), s("--color"), s("0"), s("--warnings"), s("off"), s("--ip"), s("one"), s("--connect-timeout"), s("10"), s("--openssl-timeout"), s("10")];
            if rate_n <= 1 {
                a.extend([s("--sleep"), s("1")]);
            }
            a.push(t);
            (a, None, false)
        }
        // Headless browser, confined to this one host: a fresh empty profile (no cookies or logins), every
        // other host name fails to resolve (MAP * ~NOTFOUND), and any other route goes to a dead proxy, so
        // third-party scripts, trackers and CDNs are never contacted.
        "screenshot" => (
            [
                if running_as_root() { vec![s("--no-sandbox")] } else { vec![] },
                vec![
                s("--headless"), s("--disable-gpu"), s("--hide-scrollbars"), s("--mute-audio"), s("--no-first-run"), s("--disable-extensions"), s("--disable-sync"),
                s("--disable-component-update"), s("--disable-background-networking"), s("--disable-default-apps"), s("--window-size=1366,900"), s("--virtual-time-budget=10000"),
                s("--user-data-dir=@PROFILE@"), s("--proxy-server=http://127.0.0.1:9"), format!("--proxy-bypass-list={}", e.hostname()),
                format!("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {}", e.hostname()), s("--screenshot=@SHOT@"), t,
                ],
            ]
            .concat(),
            None,
            false,
        ),
        "sqlmap" => (vec![s("-u"), t, s("--batch"), s("--level=1"), s("--risk=1"), s("--technique=BEUT"), s("--smart"), s("--disable-coloring"), s("--flush-session"), s("--crawl=0"), s("--answers=quit=N,crack=N,dict=N,continue=Y,follow=N")], None, false),
        _ => (vec![t], None, false),
    }
}

/// Chrome refuses to start as root without `--no-sandbox` (typical in containers). Only Linux needs this.
fn running_as_root() -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").map(|m| m.uid() == 0).unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn delay_ms(rate: u32) -> String {
    (1000u32 / rate.max(1)).to_string()
}

/// A scratch directory for one run (JSON report, throw-away browser profile), removed when dropped.
struct Scratch {
    dir: PathBuf,
}
impl Scratch {
    fn new() -> Scratch {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("vulnpilot-run-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        Scratch { dir }
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// What a spawned process left behind.
struct Spawned {
    stdout: String,
    stderr: String,
    exit_ok: bool,
    timed_out: bool,
}

/// Spawn `bin`, feed `stdin`, capture output, enforce the timeout. The one place a tool process is started.
async fn spawn_collect(bin: &std::path::Path, args: &[String], stdin: Option<String>, timeout: Duration) -> Option<Spawned> {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = cmd.spawn().ok()?;
    if let (Some(mut si), Some(text)) = (child.stdin.take(), stdin) {
        let _ = si.write_all(text.as_bytes()).await;
        let _ = si.write_all(b"\n").await;
        drop(si);
    } else {
        drop(child.stdin.take());
    }
    let mut out = child.stdout.take()?;
    let mut err = child.stderr.take()?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let collect = async {
        let _ = tokio::try_join!(out.read_to_end(&mut stdout), err.read_to_end(&mut stderr));
        child.wait().await
    };
    let (exit_ok, timed_out) = match tokio::time::timeout(timeout, collect).await {
        Ok(Ok(status)) => (status.success(), false),
        Ok(Err(_)) => (false, false),
        Err(_) => (false, true),
    };
    Some(Spawned { stdout: String::from_utf8_lossy(&stdout).into_owned(), stderr: String::from_utf8_lossy(&stderr).into_owned(), exit_ok, timed_out })
}

fn file_safe(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect()
}

/// Fill the `@…@` placeholders in `args` and report which were used.
struct Fill {
    scratch: Scratch,
    wordlist: Option<TempFile>,
    outfile: Option<PathBuf>,
    shot: Option<PathBuf>,
}

fn fill(args: &mut [String], wants_wordlist: bool, label: &str, opts: &RunOptions) -> Fill {
    let scratch = Scratch::new();
    let wordlist = wants_wordlist.then(write_wordlist);
    let mut f = Fill { scratch, wordlist, outfile: None, shot: None };
    for a in args.iter_mut() {
        if a.contains("@WORDLIST@") {
            if let Some(w) = &f.wordlist {
                *a = a.replace("@WORDLIST@", &w.path.to_string_lossy());
            }
        }
        if a.contains("@OUTFILE@") {
            let p = f.scratch.dir.join("out.json");
            *a = a.replace("@OUTFILE@", &p.to_string_lossy());
            f.outfile = Some(p);
        }
        if a.contains("@PROFILE@") {
            let p = f.scratch.dir.join("profile");
            *a = a.replace("@PROFILE@", &p.to_string_lossy());
        }
        if a.contains("@SHOT@") {
            let dir = opts.out_dir.clone().unwrap_or_else(|| std::env::temp_dir().join("vulnpilot-shots"));
            let _ = std::fs::create_dir_all(&dir);
            let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let p = dir.join(format!("{}-{secs}.png", file_safe(label)));
            *a = a.replace("@SHOT@", &p.to_string_lossy());
            f.shot = Some(p);
        }
    }
    f
}

fn stderr_note(stderr: &str) -> Option<String> {
    Some(stderr.lines().filter(|l| !l.trim().is_empty()).take(3).collect::<Vec<_>>().join(" / ")).filter(|s| !s.is_empty())
}

/// Run `tool` against `host`. Gates are re-checked here (defence in depth) and the ownership token is
/// required at the type level. Captures stdout/stderr, enforces a timeout, writes the audit log, and parses
/// the output into findings and recon facts.
pub async fn run(
    tool: &ExtTool,
    scope: &Scope,
    host: &str,
    active: bool,
    tor_on: bool,
    opts: &RunOptions,
    _auth: &Authorized,
) -> Result<Outcome, Refusal> {
    gate(tool, scope, host, active, tor_on)?;
    let entry = scope.find_host(host).ok_or_else(|| Refusal::NotInScope(host.to_string()))?.clone();

    let (mut args, stdin, wants_wordlist) = argv(tool, &entry, opts.rate_per_sec);
    let filled = fill(&mut args, wants_wordlist, entry.hostname(), opts);
    let bin = resolve(tool.bin).ok_or_else(|| Refusal::NotInstalled(tool.id.to_string()))?;

    let command = format!("{} {}", tool.bin, args.join(" "));
    let audit = AuditLog::open(opts.audit_log.as_deref()).ok();
    if let Some(a) = &audit {
        a.record(tool.id, entry.hostname(), &target(tool, &entry), ID, "START");
    }

    let started = Instant::now();
    let Some(sp) = spawn_collect(&bin, &args, stdin, opts.timeout).await else {
        return Err(Refusal::NotInstalled(tool.id.to_string()));
    };
    let duration_ms = started.elapsed().as_millis() as u64;

    // Tools that write a report file: the file, not stdout, is what gets parsed.
    let mut stdout = sp.stdout.clone();
    if let Some(p) = &filled.outfile {
        if let Ok(text) = std::fs::read_to_string(p) {
            stdout = text;
        }
    }
    let (findings, mut facts) = parse(tool, &entry, &stdout);
    let mut artifacts = Vec::new();
    if let Some(p) = &filled.shot {
        match std::fs::metadata(p) {
            Ok(m) if m.len() > 0 => {
                facts.push(format!("screenshot saved: {} ({} KB)", p.display(), m.len().div_ceil(1024)));
                artifacts.push(p.to_string_lossy().into_owned());
            }
            _ => facts.push("no screenshot was produced (the page may not have loaded)".to_string()),
        }
    }
    if let Some(a) = &audit {
        a.record(tool.id, entry.hostname(), &target(tool, &entry), ID, if sp.timed_out { "TIMEOUT" } else if sp.exit_ok { "OK" } else { "ERROR" });
    }
    let note = (!sp.exit_ok && findings.is_empty() && artifacts.is_empty() && facts.iter().all(|f| f.starts_with("no screenshot"))).then(|| stderr_note(&sp.stderr)).flatten();
    drop(filled);

    Ok(Outcome { command, duration_ms, exit_ok: sp.exit_ok, timed_out: sp.timed_out, findings, facts, note, artifacts })
}

// ---- local-folder tools (gitleaks, trivy, grype) -------------------------------------------------------------

/// A tool that reads a folder of YOUR code, not a host: no target, no scope entry, nothing on the network to
/// protect, so no ownership gate. `network` marks the ones that download a vulnerability database (trivy,
/// grype); those are refused in Tor mode like every other external tool, since they would not route through it.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct LocalTool {
    pub id: &'static str,
    pub bin: &'static str,
    pub summary: &'static str,
    pub install: &'static str,
    pub network: bool,
}

pub const LOCAL_TOOLS: &[LocalTool] = &[
    LocalTool { id: "gitleaks", bin: "gitleaks", network: false, summary: "committed secrets in a project folder (values are always redacted)", install: "brew install gitleaks (or go install github.com/gitleaks/gitleaks/v8@latest)" },
    LocalTool { id: "trivy", bin: "trivy", network: true, summary: "vulnerable packages, risky config and secrets in a project folder", install: "brew install trivy (or apt install trivy)" },
    LocalTool { id: "grype", bin: "grype", network: true, summary: "vulnerable packages in a project folder (offline DB after the first update)", install: "brew install grype (or curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh)" },
];

pub fn local_by_id(id: &str) -> Option<&'static LocalTool> {
    LOCAL_TOOLS.iter().find(|t| t.id.eq_ignore_ascii_case(id))
}

fn local_argv(tool: &LocalTool, dir: &std::path::Path) -> Vec<String> {
    let d = dir.to_string_lossy().into_owned();
    let s = |x: &str| x.to_string();
    match tool.id {
        // --redact: the secret value is never even written to the report file.
        "gitleaks" => vec![s("detect"), s("--source"), d, s("--no-git"), s("--no-banner"), s("--redact"), s("--exit-code"), s("0"), s("--report-format"), s("json"), s("--report-path"), s("@OUTFILE@")],
        "trivy" => vec![s("fs"), s("--quiet"), s("--format"), s("json"), s("--scanners"), s("vuln,misconfig,secret"), d],
        "grype" => vec![format!("dir:{d}"), s("-o"), s("json"), s("-q")],
        _ => vec![d],
    }
}

/// Run a local-folder tool on `dir`. Refuses a path that is not a directory, and network tools in Tor mode.
pub async fn run_local(tool: &LocalTool, dir: &std::path::Path, tor_on: bool, opts: &RunOptions) -> Result<Outcome, Refusal> {
    if tool.network && tor_on {
        return Err(Refusal::TorMode);
    }
    let dir = dir.canonicalize().ok().filter(|p| p.is_dir()).ok_or_else(|| Refusal::BadFolder(dir.display().to_string()))?;
    let bin = resolve(tool.bin).ok_or_else(|| Refusal::NotInstalled(tool.id.to_string()))?;
    let label = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "project".into());

    let mut args = local_argv(tool, &dir);
    let filled = fill(&mut args, false, &label, opts);
    let command = format!("{} {}", tool.bin, args.join(" "));
    let audit = AuditLog::open(opts.audit_log.as_deref()).ok();
    if let Some(a) = &audit {
        a.record(tool.id, "local", &dir.display().to_string(), ID, "START (local folder)");
    }
    let started = Instant::now();
    let Some(sp) = spawn_collect(&bin, &args, None, opts.timeout).await else {
        return Err(Refusal::NotInstalled(tool.id.to_string()));
    };
    let duration_ms = started.elapsed().as_millis() as u64;
    let mut stdout = sp.stdout.clone();
    if let Some(p) = &filled.outfile {
        if let Ok(text) = std::fs::read_to_string(p) {
            stdout = text;
        }
    }
    let (findings, facts) = parse_local(tool, &label, &stdout);
    if let Some(a) = &audit {
        a.record(tool.id, "local", &dir.display().to_string(), ID, if sp.timed_out { "TIMEOUT" } else if sp.exit_ok { "OK" } else { "ERROR" });
    }
    let note = (!sp.exit_ok && findings.is_empty() && facts.is_empty()).then(|| stderr_note(&sp.stderr)).flatten();
    drop(filled);
    Ok(Outcome { command, duration_ms, exit_ok: sp.exit_ok, timed_out: sp.timed_out, findings, facts, note, artifacts: vec![] })
}

pub const ID: &str = "tools";

struct TempFile {
    path: PathBuf,
}
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
fn write_wordlist() -> TempFile {
    let name = format!("vulnpilot-wl-{}.txt", std::process::id());
    let path = std::env::temp_dir().join(name);
    let _ = std::fs::write(&path, WORDLIST.join("\n"));
    TempFile { path }
}

include!("tools_parse.rs");

#[cfg(test)]
mod tests {
    use super::*;

    fn scope_with(active_ok: bool) -> Scope {
        Scope::from_yaml_str(&format!(
            "rate_limit_per_sec: 10\nrequire_ownership_proof: false\nhosts:\n  - host: app.example.com\n    scheme: https\n    active_ok: {active_ok}\n"
        ))
        .unwrap()
    }

    #[test]
    fn out_of_scope_is_refused() {
        let s = scope_with(true);
        let t = by_id("httpx").unwrap();
        assert_eq!(gate(t, &s, "other.example.com", false, false), Err(Refusal::NotInScope("other.example.com".into())));
    }

    #[test]
    fn active_tool_needs_active_and_opt_in() {
        let t = by_id("sqlmap").unwrap();
        // active flag off
        assert!(matches!(gate(t, &scope_with(true), "app.example.com", false, false), Err(Refusal::NeedsActive(_))));
        // host opt-in off
        assert!(matches!(gate(t, &scope_with(false), "app.example.com", true, false), Err(Refusal::NeedsActive(_))));
    }

    #[test]
    fn passive_tool_does_not_need_active() {
        let t = by_id("subfinder").unwrap();
        let r = gate(t, &scope_with(false), "app.example.com", false, false);
        // either Ok (installed) or NotInstalled — never NeedsActive
        assert!(!matches!(r, Err(Refusal::NeedsActive(_))));
    }

    #[test]
    fn tor_mode_refuses_every_external_tool() {
        let s = scope_with(true);
        for t in TOOLS.iter().filter(|t| !t.via_scan) {
            assert_eq!(gate(t, &s, "app.example.com", true, true), Err(Refusal::TorMode), "{}", t.id);
        }
    }

    #[test]
    fn nuclei_points_to_the_scan() {
        let t = by_id("nuclei").unwrap();
        assert!(matches!(gate(t, &scope_with(true), "app.example.com", true, false), Err(Refusal::ViaScan(_))));
    }

    #[test]
    fn sqlmap_argv_is_detection_only() {
        let e = scope_with(true).find_host("app.example.com").unwrap().clone();
        let (args, _, _) = argv(by_id("sqlmap").unwrap(), &e, 10);
        let joined = args.join(" ");
        assert!(joined.contains("--level=1") && joined.contains("--risk=1"));
        assert!(joined.contains("--technique=BEUT"), "no stacked queries");
        assert!(!joined.contains("--dump"), "never dumps data");
        assert!(!joined.contains("--os-shell") && !joined.contains("--os-pwn"), "never takes a shell");
    }

    #[test]
    fn nmap_grepable_open_ports_parsed_and_sensitive_flagged() {
        let out = "Host: 1.2.3.4 ()\tPorts: 80/open/tcp//http//nginx 1.25/, 3306/open/tcp//mysql//MySQL 8/, 22/closed/tcp//ssh///\tIgnored State: filtered (997)\n";
        let ports = nmap_ports(out);
        assert_eq!(ports.len(), 2, "only open ports");
        assert!(ports.iter().any(|(p, _, s, _, sens)| *p == 80 && s == "http" && !*sens));
        assert!(ports.iter().any(|(p, _, _, _, sens)| *p == 3306 && *sens), "mysql is sensitive");
    }

    #[test]
    fn sqlmap_vulnerable_output_becomes_a_critical_finding() {
        let e = scope_with(true).find_host("app.example.com").unwrap().clone();
        let vuln = "GET parameter 'id' is vulnerable. Do you want to keep testing?\nthe back-end DBMS is PostgreSQL\n";
        let (f, _) = parse(by_id("sqlmap").unwrap(), &e, vuln);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].check_id, "sqlmap");

        let clean = "all tested parameters do not appear to be injectable.\n";
        let (f2, facts) = parse(by_id("sqlmap").unwrap(), &e, clean);
        assert!(f2.is_empty() && !facts.is_empty());
    }

    #[test]
    fn subfinder_jsonl_becomes_facts() {
        let e = scope_with(true).find_host("app.example.com").unwrap().clone();
        let out = "{\"host\":\"a.example.com\"}\n{\"host\":\"b.example.com\"}\nnoise\n";
        let (f, facts) = parse(by_id("subfinder").unwrap(), &e, out);
        assert!(f.is_empty());
        assert_eq!(facts, vec!["subdomain a.example.com", "subdomain b.example.com"]);
    }

    #[test]
    fn screenshot_browser_is_confined_to_the_one_host() {
        let e = scope_with(false).find_host("app.example.com").unwrap().clone();
        let (args, _, _) = argv(by_id("screenshot").unwrap(), &e, 10);
        let j = args.join(" ");
        assert!(j.contains("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE app.example.com"), "every other name must fail to resolve");
        assert!(j.contains("--proxy-server=http://127.0.0.1:9") && j.contains("--proxy-bypass-list=app.example.com"), "everything else goes to a dead proxy");
        assert!(j.contains("--user-data-dir=@PROFILE@"), "fresh profile: no cookies or logins");
        assert_eq!(args.last().unwrap(), "https://app.example.com");
        assert_eq!(by_id("screenshot").unwrap().intensity, Intensity::Passive);
    }

    #[test]
    fn testssl_and_screenshot_obey_the_gates() {
        let t = by_id("testssl").unwrap();
        assert_eq!(t.intensity, Intensity::Active, "many handshakes and attack probes: needs --active");
        assert!(matches!(gate(t, &scope_with(false), "app.example.com", true, false), Err(Refusal::NeedsActive(_))));
        assert_eq!(gate(by_id("screenshot").unwrap(), &scope_with(true), "app.example.com", false, true), Err(Refusal::TorMode));
    }

    #[test]
    fn testssl_json_becomes_findings_and_facts() {
        let e = scope_with(true).find_host("app.example.com").unwrap().clone();
        let out = r#"[
          {"id":"SSLv3","ip":"1.2.3.4","port":"443","severity":"HIGH","finding":"offered"},
          {"id":"TLS1_3","port":"443","severity":"OK","finding":"offered with final"},
          {"id":"heartbleed","port":"443","severity":"CRITICAL","cve":"CVE-2014-0160","finding":"VULNERABLE"},
          {"id":"heartbleed","port":"443","severity":"CRITICAL","cve":"CVE-2014-0160","finding":"VULNERABLE"},
          {"id":"BREACH","port":"443","severity":"INFO","finding":"no HTTP compression"},
          {"id":"cert_notAfter","port":"443","severity":"OK","finding":"2027-01-01"}
        ]"#;
        let (f, facts) = parse(by_id("testssl").unwrap(), &e, out);
        assert_eq!(f.len(), 2, "INFO/OK are not findings and duplicates collapse");
        let hb = f.iter().find(|x| x.title.starts_with("Heartbleed")).unwrap();
        assert_eq!(hb.severity, Severity::Critical);
        assert_eq!(hb.cve.as_deref(), Some("CVE-2014-0160"));
        assert!(f.iter().any(|x| x.title == "Obsolete protocol SSLv3 offered"));
        assert!(facts.iter().any(|x| x == "TLS1_3: offered with final") && facts.iter().any(|x| x.starts_with("cert_notAfter")));
        assert!(parse(by_id("testssl").unwrap(), &e, "not json").0.is_empty());
    }

    #[test]
    fn local_tool_reports_never_carry_secret_values() {
        let gl = local_by_id("gitleaks").unwrap();
        let out = r#"[{"Description":"AWS Access Key","StartLine":12,"File":"src/a.js","RuleID":"aws-access-token","Secret":"AKIAABCDEFGHIJKLMNOP","Match":"key=AKIAABCDEFGHIJKLMNOP"}]"#;
        let (f, facts) = parse_local(gl, "proj", out);
        assert_eq!(f.len(), 1);
        let all = format!("{:?}{:?}", f[0].evidence, f[0].title);
        assert!(!all.contains("AKIAABCDEFGHIJKLMNOP"), "{all}");
        assert_eq!(f[0].endpoint, "src/a.js:12");
        assert!(facts[0].contains("1 secret"));
    }

    #[test]
    fn trivy_and_grype_json_parse() {
        let tr = r#"{"Results":[{"Target":"package-lock.json","Vulnerabilities":[{"VulnerabilityID":"CVE-2020-8203","PkgName":"lodash","InstalledVersion":"4.17.15","FixedVersion":"4.17.19","Severity":"HIGH","Title":"prototype pollution"}],"Misconfigurations":[{"Title":"Root user","Severity":"MEDIUM","Message":"runs as root"}]}]}"#;
        let (f, _) = parse_local(local_by_id("trivy").unwrap(), "p", tr);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].cve.as_deref(), Some("CVE-2020-8203"));
        let gr = r#"{"matches":[{"vulnerability":{"id":"GHSA-xxxx","severity":"Critical","fix":{"versions":["2.0.1"]}},"artifact":{"name":"foo","version":"1.0.0","type":"npm"}}]}"#;
        let (g, _) = parse_local(local_by_id("grype").unwrap(), "p", gr);
        assert_eq!(g[0].severity, Severity::Critical);
        assert!(g[0].cve.is_none(), "only CVE ids go in the cve field");
        assert!(g[0].evidence.note.contains("2.0.1"));
    }

    #[tokio::test]
    async fn local_tools_refuse_bad_folders_and_tor() {
        let opts = RunOptions::default();
        let gl = local_by_id("gitleaks").unwrap();
        // the folder check comes before the install check, so this holds on any machine
        assert!(matches!(run_local(gl, std::path::Path::new("/definitely/not/here"), false, &opts).await, Err(Refusal::BadFolder(_))));
        let tr = local_by_id("trivy").unwrap();
        assert!(matches!(run_local(tr, std::path::Path::new("."), true, &opts).await, Err(Refusal::TorMode)), "database download would not use Tor");
    }

    #[test]
    fn binaries_resolve_through_aliases() {
        assert_eq!(candidates("testssl.sh"), vec!["testssl.sh", "testssl"]);
        assert!(candidates("chromium").contains(&"google-chrome"));
        assert_eq!(candidates("nmap"), vec!["nmap"]);
    }

    #[test]
    fn targets_come_from_the_scope_entry() {
        let e = scope_with(true).find_host("app.example.com").unwrap().clone();
        assert_eq!(target(by_id("httpx").unwrap(), &e), "https://app.example.com");
        assert_eq!(target(by_id("tlsx").unwrap(), &e), "app.example.com:443");
        assert_eq!(target(by_id("subfinder").unwrap(), &e), "app.example.com");
    }
}
