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
    ExtTool { id: "sqlmap", bin: "sqlmap", intensity: Intensity::Active, kind: Kind::Url, via_scan: false,
        summary: "SQL-injection DETECTION only (level 1, risk 1, no data access)", install: "brew install sqlmap (or pip install sqlmap)" },
    // ---- integrated through the scan proxy -----------------------------------------------------------------
    ExtTool { id: "nuclei", bin: "nuclei", intensity: Intensity::Active, kind: Kind::Url, via_scan: true,
        summary: "template scanner — runs inside the scan, through the scope proxy", install: crate::nuclei::INSTALL_HINT },
];

pub fn by_id(id: &str) -> Option<&'static ExtTool> {
    TOOLS.iter().find(|t| t.id.eq_ignore_ascii_case(id))
}

/// Is the binary on `PATH`? (no execution, just a lookup)
pub fn installed(bin: &str) -> bool {
    which(bin).is_some()
}

fn which(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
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
}

/// How a run is bounded. `timeout` kills a stuck tool; `rate` feeds each tool's own rate-limit flag.
#[derive(Debug, Clone)]
pub struct RunOptions {
    pub rate_per_sec: u32,
    pub audit_log: Option<PathBuf>,
    pub timeout: Duration,
}

impl Default for RunOptions {
    fn default() -> Self {
        RunOptions { rate_per_sec: 10, audit_log: None, timeout: Duration::from_secs(300) }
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
        "sqlmap" => (vec![s("-u"), t, s("--batch"), s("--level=1"), s("--risk=1"), s("--technique=BEUT"), s("--smart"), s("--disable-coloring"), s("--flush-session"), s("--crawl=0"), s("--answers=quit=N,crack=N,dict=N,continue=Y,follow=N")], None, false),
        _ => (vec![t], None, false),
    }
}

fn delay_ms(rate: u32) -> String {
    (1000u32 / rate.max(1)).to_string()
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
    let mut wordlist_file: Option<TempFile> = None;
    if wants_wordlist {
        let f = write_wordlist();
        for a in &mut args {
            if a == "@WORDLIST@" {
                *a = f.path.to_string_lossy().into_owned();
            }
        }
        wordlist_file = Some(f);
    }

    let command = format!("{} {}", tool.bin, args.join(" "));
    let audit = AuditLog::open(opts.audit_log.as_deref()).ok();
    if let Some(a) = &audit {
        a.record(tool.id, entry.hostname(), &target(tool, &entry), ID, "START");
    }

    let started = Instant::now();
    let mut cmd = Command::new(tool.bin);
    cmd.args(&args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return Err(Refusal::NotInstalled(tool.id.to_string())),
    };
    if let (Some(mut si), Some(text)) = (child.stdin.take(), stdin) {
        let _ = si.write_all(text.as_bytes()).await;
        let _ = si.write_all(b"\n").await;
        drop(si);
    } else {
        drop(child.stdin.take());
    }
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    let collect = async {
        let _ = tokio::try_join!(out.read_to_end(&mut stdout), err.read_to_end(&mut stderr));
        child.wait().await
    };
    let (exit_ok, timed_out) = match tokio::time::timeout(opts.timeout, collect).await {
        Ok(Ok(status)) => (status.success(), false),
        Ok(Err(_)) => (false, false),
        Err(_) => (false, true),
    };
    drop(wordlist_file);

    let duration_ms = started.elapsed().as_millis() as u64;
    let stdout = String::from_utf8_lossy(&stdout).into_owned();
    let stderr = String::from_utf8_lossy(&stderr).into_owned();
    let (findings, facts) = parse(tool, &entry, &stdout);
    if let Some(a) = &audit {
        a.record(tool.id, entry.hostname(), &target(tool, &entry), ID, if timed_out { "TIMEOUT" } else if exit_ok { "OK" } else { "ERROR" });
    }
    let note = (!exit_ok && findings.is_empty() && facts.is_empty())
        .then(|| stderr.lines().filter(|l| !l.trim().is_empty()).take(3).collect::<Vec<_>>().join(" / "))
        .filter(|s| !s.is_empty());

    Ok(Outcome { command, duration_ms, exit_ok, timed_out, findings, facts, note })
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
    fn targets_come_from_the_scope_entry() {
        let e = scope_with(true).find_host("app.example.com").unwrap().clone();
        assert_eq!(target(by_id("httpx").unwrap(), &e), "https://app.example.com");
        assert_eq!(target(by_id("tlsx").unwrap(), &e), "app.example.com:443");
        assert_eq!(target(by_id("subfinder").unwrap(), &e), "app.example.com");
    }
}
