//! Nuclei integration: breadth. Nuclei ships thousands of community templates (CVEs, exposed panels,
//! misconfigurations) updated almost daily, which is how this tool stays current without maintaining them.
//!
//! Safety design (the reason this is more than "spawn a process"):
//! * Nuclei makes its own HTTP requests, so it is run **through** [`ScopeProxy`]: every request it sends is
//!   forwarded via `ScopedClient`, so scope, the GET/HEAD/OPTIONS method policy, the rate limit, the per-host
//!   concurrency cap, the stop flag and the audit log apply to Nuclei traffic too.
//! * Targets are never user strings: the list is generated from `scope.yaml` and uses synthetic addresses.
//! * Only `http` templates run (`-type http`); OAST/interactsh is disabled (`-no-interactsh`) so nothing is
//!   sent to third-party servers; update checks are disabled; stdin is closed.
//! * Intrusive categories are NEVER run, even with `--active` (see [`NEVER_TAGS`]).
//!
//! Residual risk, stated plainly: Nuclei itself is not sandboxed. The proxy catches everything that goes through
//! Nuclei's HTTP client, and `-proxy-internal` extends that to its internal requests, but a template type other
//! than http (which `-type http` excludes) could in principle open its own sockets.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use url::Url;

use crate::client::ScopedClient;
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::scope::HostEntry;
use crate::scopeproxy::ScopeProxy;
use crate::threat::ThreatData;

pub const INSTALL_HINT: &str = "install Nuclei with `brew install nuclei` (or `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`), then run `vulnpilot-cli sync` to fetch templates";

/// Finding `check_id`s. Two ids so a passive rescan never "resolves" findings only the active tier could produce.
pub const CHECK_SAFE: &str = "nuclei";
pub const CHECK_ACTIVE: &str = "nuclei-active";

/// Templates run by default (read-only detection: versions, exposures, misconfigurations, panels).
pub const SAFE_TAGS: &[&str] = &["tech", "exposure", "exposures", "misconfig", "misconfiguration", "config", "panel", "token", "tokens", "disclosure", "cve", "cves"];

/// Added only under `--active` on a host with `active_ok: true`: reflected-input and injection-signature probes.
pub const ACTIVE_TAGS: &[&str] = &["xss", "lfi", "ssti", "redirect", "crlf"];

/// Never run, in either tier. These categories change state, guess credentials, exhaust resources, execute
/// commands, or depend on third-party servers, which this tool does not do. (The spec lets `--active` unlock
/// "intrusive" templates; that conflicts with "never write, brute-force or log in", so they are left out.)
pub const NEVER_TAGS: &[&str] = &[
    "dos", "intrusive", "fuzz", "fuzzing", "bruteforce", "brute-force", "default-login", "default-logins", "oast", "interactsh", "ssrf", "rce", "sqli",
    "deserialization", "upload", "exploit",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NucleiTier {
    Safe,
    Active,
}

impl NucleiTier {
    pub fn check_id(self) -> &'static str {
        match self {
            NucleiTier::Safe => CHECK_SAFE,
            NucleiTier::Active => CHECK_ACTIVE,
        }
    }
    pub fn finding_tier(self) -> Tier {
        match self {
            NucleiTier::Safe => Tier::Passive,
            NucleiTier::Active => Tier::Active,
        }
    }
    fn tags(self) -> Vec<&'static str> {
        match self {
            NucleiTier::Safe => SAFE_TAGS.to_vec(),
            // the active run is ADDITIONAL coverage, so it only carries the active categories
            NucleiTier::Active => ACTIVE_TAGS.to_vec(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NucleiOptions {
    /// Explicit binary; otherwise `VULNPILOT_NUCLEI`, then PATH, then `~/go/bin/nuclei`.
    pub binary: Option<PathBuf>,
    /// Explicit templates directory; otherwise `~/nuclei-templates` or `~/.local/nuclei-templates`.
    pub templates_dir: Option<PathBuf>,
    /// Hard cap on one run.
    pub max_runtime: Duration,
    pub concurrency: u32,
    /// Extra environment for the child (tests point `HOME` at a scratch directory).
    pub extra_env: Vec<(String, String)>,
}

impl Default for NucleiOptions {
    fn default() -> Self {
        NucleiOptions { binary: None, templates_dir: None, max_runtime: Duration::from_secs(45 * 60), concurrency: 4, extra_env: vec![] }
    }
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn is_executable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

pub fn find_binary(opts: &NucleiOptions) -> Option<PathBuf> {
    if let Some(b) = &opts.binary {
        return is_executable(b).then(|| b.clone());
    }
    if let Some(e) = std::env::var_os("VULNPILOT_NUCLEI").map(PathBuf::from) {
        return is_executable(&e).then_some(e);
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let c = dir.join("nuclei");
            if is_executable(&c) {
                return Some(c);
            }
        }
    }
    let c = home()?.join("go").join("bin").join("nuclei");
    is_executable(&c).then_some(c)
}

pub fn find_templates(opts: &NucleiOptions) -> Option<PathBuf> {
    if let Some(d) = &opts.templates_dir {
        return d.is_dir().then(|| d.clone());
    }
    let h = home()?;
    [h.join("nuclei-templates"), h.join(".local").join("nuclei-templates")].into_iter().find(|d| d.is_dir())
}

/// The exact argument list (also what the tests assert on). Pure.
pub fn build_args(tier: NucleiTier, targets_file: &Path, proxy_url: &str, rate: u32, templates: Option<&Path>, concurrency: u32) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "-list".into(),
        targets_file.to_string_lossy().into_owned(),
        // every request, including Nuclei's internal ones, goes through the scope proxy
        "-proxy".into(),
        proxy_url.into(),
        "-proxy-internal".into(),
        "-jsonl".into(),
        "-silent".into(),
        "-no-color".into(),
        // nothing may be sent to third-party OAST servers or update endpoints
        "-no-interactsh".into(),
        "-disable-update-check".into(),
        "-no-stdin".into(),
        // omit bulky/sensitive raw request+response and the encoded template from the output
        "-omit-raw".into(),
        "-omit-template".into(),
        "-type".into(),
        "http".into(),
        "-tags".into(),
        tier.tags().join(","),
        "-exclude-tags".into(),
        NEVER_TAGS.join(","),
        "-severity".into(),
        "info,low,medium,high,critical".into(),
        "-rate-limit".into(),
        rate.to_string(),
        "-concurrency".into(),
        concurrency.to_string(),
        "-bulk-size".into(),
        "1".into(),
        "-timeout".into(),
        "30".into(),
        "-retries".into(),
        "0".into(),
    ];
    if let Some(t) = templates {
        a.push("-templates".into());
        a.push(t.to_string_lossy().into_owned());
    }
    a
}

// ---- output ---------------------------------------------------------------------------------------------

fn sev(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

fn clip(s: &str, n: usize) -> String {
    let flat: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if flat.chars().count() <= n {
        flat
    } else {
        format!("{}…", flat.chars().take(n).collect::<String>())
    }
}

/// One finding line from Nuclei's `-jsonl` output, mapped to a [`Finding`].
/// `to_real` turns Nuclei's (synthetic) URL back into the real host entry and `path?query`.
pub fn finding_from_line(line: &str, tier: NucleiTier, threat: &ThreatData, to_real: &dyn Fn(&str) -> Option<(HostEntry, String)>) -> Option<(String, Finding)> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let id = v.get("template-id")?.as_str()?;
    let matched = v.get("matched-at").and_then(|x| x.as_str()).or_else(|| v.get("host").and_then(|x| x.as_str()))?;
    let (entry, endpoint) = to_real(matched)?;
    let info = v.get("info")?;

    let name = info.get("name").and_then(|x| x.as_str()).unwrap_or(id);
    let mut severity = sev(info.get("severity").and_then(|x| x.as_str()).unwrap_or("info"));
    let class = info.get("classification");
    let cves: Vec<String> = class
        .and_then(|c| c.get("cve-id"))
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|c| c.as_str().map(|s| s.to_ascii_uppercase())).collect())
        .unwrap_or_default();
    // a KEV CVE is the one that scores; and exploited-in-the-wild is always Critical
    let cve = cves.iter().find(|c| threat.is_kev(c)).or_else(|| cves.first()).cloned();
    if cves.iter().any(|c| threat.is_kev(c)) {
        severity = Severity::Critical;
    }

    let mut note = format!("Template `{id}` matched");
    if let Some(m) = v.get("matcher-name").and_then(|x| x.as_str()) {
        note.push_str(&format!(" ({m})"));
    }
    note.push('.');
    if let Some(d) = info.get("description").and_then(|x| x.as_str()).filter(|d| !d.trim().is_empty()) {
        note.push(' ');
        note.push_str(&clip(d, 300));
    }
    if cves.len() > 1 {
        note.push_str(&format!(" Linked CVEs: {}.", cves.join(", ")));
    }
    let extracted: Vec<String> = v.get("extracted-results").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|e| e.as_str().map(String::from)).collect()).unwrap_or_default();
    let snippet = (!extracted.is_empty()).then(|| extracted.join("\n"));

    let remediation = info
        .get("remediation")
        .and_then(|x| x.as_str())
        .filter(|r| !r.trim().is_empty())
        .map(|r| clip(r, 600))
        .unwrap_or_else(|| {
            let refs: Vec<&str> = info.get("reference").and_then(|r| r.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).take(3).collect()).unwrap_or_default();
            if refs.is_empty() {
                "Review the template's references and apply the vendor's fix or mitigation; restrict access to the affected component if it does not need to be public.".to_string()
            } else {
                format!("Apply the vendor's fix or mitigation. References: {}", refs.join(", "))
            }
        });

    let real_url = {
        let mut u = entry.base_url();
        let (p, q) = endpoint.split_once('?').map(|(p, q)| (p.to_string(), Some(q.to_string()))).unwrap_or((endpoint.clone(), None));
        u.set_path(&p);
        u.set_query(q.as_deref());
        u.to_string()
    };
    let path = endpoint.clone();
    let mut f = Finding::new(
        tier.check_id(),
        clip(name, 120),
        severity,
        tier.finding_tier(),
        &entry.host,
        format!("{path} [{id}]"),
        Evidence::new(format!("nuclei template {id} → {real_url}"), note, snippet.as_deref()),
        remediation,
    );
    f.cve = cve;
    Some((entry.host.clone(), f))
}

#[derive(Debug, Default)]
pub struct NucleiRun {
    pub findings: Vec<(String, Finding)>,
    pub requests: usize,
    pub blocked: usize,
    pub errors: Vec<String>,
    /// The process ran to a clean exit (not stopped, not timed out): only then can its absence of a finding mean anything.
    pub completed: bool,
    pub stderr_tail: Vec<String>,
}

/// Run one tier against `hosts` (all of which must be in the client's scope).
pub async fn run_tier(client: &ScopedClient, hosts: &[HostEntry], tier: NucleiTier, opts: &NucleiOptions, threat: &ThreatData) -> Result<NucleiRun> {
    let bin = find_binary(opts).ok_or_else(|| anyhow!("nuclei is not installed: {INSTALL_HINT}"))?;
    let templates = find_templates(opts);
    if templates.is_none() {
        bail!("no Nuclei templates found (looked in ~/nuclei-templates): run `vulnpilot-cli sync` to fetch them");
    }
    if hosts.is_empty() {
        return Ok(NucleiRun { completed: true, ..Default::default() });
    }

    let proxy = ScopeProxy::start(client.clone(), hosts, tier.check_id(), tier == NucleiTier::Active).await?;
    let dir = std::env::temp_dir().join(format!("vp-nuclei-{}-{}", std::process::id(), rand::random::<u32>()));
    std::fs::create_dir_all(&dir)?;
    let targets_file = dir.join("targets.txt");
    // the only thing Nuclei is ever told to scan: synthetic addresses generated from scope.yaml
    std::fs::write(&targets_file, proxy.targets.iter().map(|(u, _)| u.clone()).collect::<Vec<_>>().join("\n") + "\n")?;

    let rate = client.scope().rate_limit_per_sec;
    let args = build_args(tier, &targets_file, &proxy.proxy_url(), rate, templates.as_deref(), opts.concurrency);

    let mut cmd = Command::new(&bin);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        // Nuclei must use ONLY our proxy: no inherited proxy settings, no telemetry/update prompts
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("DISABLE_NUCLEI_TELEMETRY", "1");
    for (k, v) in &opts.extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().with_context(|| format!("could not start {}", bin.display()))?;

    let stdout = child.stdout.take().expect("piped");
    let stderr = child.stderr.take().expect("piped");
    let mut out_lines = BufReader::new(stdout).lines();
    let mut err_lines = BufReader::new(stderr).lines();

    let mut run = NucleiRun::default();
    let deadline = tokio::time::Instant::now() + opts.max_runtime;
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut stopped = false;
    let mut timed_out = false;
    let (mut out_open, mut err_open) = (true, true);
    let mut seen = std::collections::HashSet::new();

    let to_real = |u: &str| proxy.to_real(u);
    while out_open || err_open {
        tokio::select! {
            line = out_lines.next_line(), if out_open => match line {
                Ok(Some(l)) => {
                    if let Some((host, f)) = finding_from_line(&l, tier, threat, &to_real) {
                        if seen.insert(f.key()) {
                            run.findings.push((host, f));
                        }
                    }
                }
                _ => out_open = false,
            },
            line = err_lines.next_line(), if err_open => match line {
                Ok(Some(l)) => {
                    run.stderr_tail.push(clip(&l, 300));
                    if run.stderr_tail.len() > 30 {
                        run.stderr_tail.remove(0);
                    }
                }
                _ => err_open = false,
            },
            _ = tick.tick() => {
                if client.is_stopped() {
                    stopped = true;
                    let _ = child.start_kill();
                    break;
                }
                if tokio::time::Instant::now() > deadline {
                    timed_out = true;
                    let _ = child.start_kill();
                    break;
                }
            }
        }
    }

    let status = child.wait().await;
    run.requests = proxy.stats.requests.load(Ordering::Relaxed);
    run.blocked = proxy.stats.blocked.load(Ordering::Relaxed);
    let ok = matches!(&status, Ok(s) if s.success());
    run.completed = ok && !stopped && !timed_out;
    if stopped {
        run.errors.push("nuclei was stopped before it finished".into());
    } else if timed_out {
        run.errors.push(format!("nuclei hit the {} minute limit and was stopped", opts.max_runtime.as_secs() / 60));
    } else if !ok {
        let why = run.stderr_tail.iter().rev().find(|l| !l.trim().is_empty()).cloned().unwrap_or_default();
        run.errors.push(format!("nuclei exited with an error ({}){}", status.map(|s| s.to_string()).unwrap_or_else(|e| e.to_string()), if why.is_empty() { String::new() } else { format!(": {why}") }));
    }
    let _ = std::fs::remove_dir_all(&dir);
    drop(proxy);
    Ok(run)
}

/// `nuclei -update-templates` for `sync`. The only network call Nuclei makes on its own, and only when asked.
pub async fn update_templates(opts: &NucleiOptions) -> Result<String> {
    if crate::tor::is_on() {
        anyhow::bail!("Tor mode is on: the nuclei template downloader would connect directly, so it is not run");
    }
    let bin = find_binary(opts).ok_or_else(|| anyhow!("nuclei is not installed: {INSTALL_HINT}"))?;
    let mut cmd = Command::new(&bin);
    cmd.arg("-update-templates").arg("-no-color").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    if let Some(d) = &opts.templates_dir {
        cmd.arg("-update-template-dir").arg(d);
    }
    let out = tokio::time::timeout(Duration::from_secs(600), cmd.output()).await.map_err(|_| anyhow!("template update timed out"))??;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        let last = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").to_string();
        bail!("nuclei -update-templates failed: {}", clip(&last, 200));
    }
    Ok(text.lines().rev().find(|l| !l.trim().is_empty()).map(|l| clip(l, 200)).unwrap_or_else(|| "templates updated".into()))
}

/// Used by the pipeline to decide what to say when Nuclei cannot run.
pub fn availability(opts: &NucleiOptions) -> Result<(), String> {
    if find_binary(opts).is_none() {
        return Err(format!("nuclei is not installed: {INSTALL_HINT}"));
    }
    if find_templates(opts).is_none() {
        return Err("nuclei has no templates yet: run `vulnpilot-cli sync` to fetch them".into());
    }
    Ok(())
}

pub fn url_host(u: &str) -> Option<String> {
    Url::parse(u).ok()?.host_str().map(String::from)
}

#[allow(dead_code)]
fn _assert_send(_: Arc<ScopedClient>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::Scope;

    fn entry() -> HostEntry {
        Scope::from_yaml_str("hosts:\n  - host: app.example.com\n").unwrap().hosts[0].clone()
    }

    fn mapper(u: &str) -> Option<(HostEntry, String)> {
        let url = Url::parse(u).ok()?;
        if url.host_str()? != "127.77.0.1" {
            return None;
        }
        let mut ep = url.path().to_string();
        if let Some(q) = url.query() {
            ep.push('?');
            ep.push_str(q);
        }
        Some((entry(), ep))
    }

    const HIT: &str = r#"{"template-id":"git-config","template-path":"/t/git-config.yaml","info":{"name":"Git Config File","author":["x"],"tags":["config","exposure"],
        "description":"Git config exposed.","reference":["https://example.test/ref"],"severity":"medium",
        "classification":{"cve-id":["CVE-2099-1111","CVE-2099-2222"],"cwe-id":["CWE-200"]}},"type":"http","host":"http://127.77.0.1","matched-at":"http://127.77.0.1/.git/config?x=1",
        "extracted-results":["DB_PASSWORD=hunter2hunter2"],"matcher-name":"cfg","timestamp":"2026-12-01T00:00:00Z","matcher-status":true}"#;

    #[test]
    fn args_are_the_safe_set_and_route_everything_through_the_proxy() {
        let a = build_args(NucleiTier::Safe, Path::new("/t/targets.txt"), "http://127.0.0.1:9999", 5, Some(Path::new("/tpl")), 4);
        let has = |flag: &str| a.iter().any(|x| x == flag);
        let val = |flag: &str| a.iter().position(|x| x == flag).and_then(|i| a.get(i + 1)).cloned();
        for f in ["-proxy", "-proxy-internal", "-no-interactsh", "-disable-update-check", "-no-stdin", "-omit-raw", "-jsonl", "-silent"] {
            assert!(has(f), "missing {f}: {a:?}");
        }
        assert_eq!(val("-proxy").as_deref(), Some("http://127.0.0.1:9999"));
        assert_eq!(val("-type").as_deref(), Some("http"), "only http templates");
        assert_eq!(val("-list").as_deref(), Some("/t/targets.txt"));
        assert_eq!(val("-rate-limit").as_deref(), Some("5"));
        assert_eq!(val("-templates").as_deref(), Some("/tpl"));
        assert_eq!(val("-retries").as_deref(), Some("0"));
        assert!(!has("-follow-redirects") && !has("-update-templates") && !has("-target") && !has("-u"), "never a raw target");
        let tags = val("-tags").unwrap();
        assert!(tags.contains("exposure") && tags.contains("cve") && !tags.contains("xss"));
    }

    #[test]
    fn active_tier_adds_only_the_active_categories_and_never_the_forbidden_ones() {
        let a = build_args(NucleiTier::Active, Path::new("/t"), "http://127.0.0.1:1", 5, None, 4);
        let tags = a[a.iter().position(|x| x == "-tags").unwrap() + 1].clone();
        assert_eq!(tags, "xss,lfi,ssti,redirect,crlf");
        let never = a[a.iter().position(|x| x == "-exclude-tags").unwrap() + 1].clone();
        for t in ["dos", "intrusive", "bruteforce", "default-login", "oast", "rce", "sqli", "fuzz", "exploit", "upload", "deserialization"] {
            assert!(never.split(',').any(|x| x == t), "{t} must always be excluded");
        }
        for t in SAFE_TAGS.iter().chain(ACTIVE_TAGS) {
            assert!(!NEVER_TAGS.contains(t), "{t} is both allowed and forbidden");
        }
        assert!(!a.iter().any(|x| x == "-templates"), "no templates dir given, none passed");
    }

    #[test]
    fn a_hit_becomes_a_finding_on_the_real_host_with_redacted_evidence() {
        let (host, f) = finding_from_line(HIT, NucleiTier::Safe, &ThreatData::default(), &mapper).unwrap();
        assert_eq!(host, "app.example.com");
        assert_eq!(f.check_id, "nuclei");
        assert_eq!(f.endpoint, "/.git/config?x=1 [git-config]");
        assert_eq!(f.host, "app.example.com", "the synthetic address never leaks into findings");
        assert!(!f.evidence.request.contains("127.77.0.1") && f.evidence.request.contains("https://app.example.com/.git/config?x=1"), "{}", f.evidence.request);
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.cve.as_deref(), Some("CVE-2099-1111"));
        assert_eq!(f.tier, Tier::Passive);
        assert!(f.evidence.note.contains("Template `git-config` matched (cfg)") && f.evidence.note.contains("CVE-2099-2222"));
        let snip = f.evidence.snippet.unwrap();
        assert!(!snip.contains("hunter2") && snip.contains("DB_PASSWORD=[redacted"), "extracted results are redacted: {snip}");
        assert!(f.remediation.contains("References: https://example.test/ref"));
    }

    #[test]
    fn kev_cve_wins_and_forces_critical() {
        let mut t = ThreatData::default();
        t.kev.insert("CVE-2099-2222".into(), Default::default());
        let (_, f) = finding_from_line(HIT, NucleiTier::Active, &t, &mapper).unwrap();
        assert_eq!(f.cve.as_deref(), Some("CVE-2099-2222"));
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!((f.check_id.as_str(), f.tier), ("nuclei-active", Tier::Active));
    }

    #[test]
    fn junk_foreign_urls_and_missing_fields_are_ignored() {
        let none = |l: &str| finding_from_line(l, NucleiTier::Safe, &ThreatData::default(), &mapper).is_none();
        assert!(none("[INF] Using Nuclei Engine"));
        assert!(none("{}"));
        assert!(none(r#"{"template-id":"x","info":{"name":"n","severity":"low"},"matched-at":"http://evil.example/"}"#), "a URL that is not one of ours is dropped");
        assert!(none(r#"{"template-id":"x","matched-at":"http://127.77.0.1/"}"#));
    }

    #[test]
    fn severity_mapping() {
        assert_eq!([sev("critical"), sev("HIGH"), sev("medium"), sev("low"), sev("info"), sev("unknown"), sev("")], [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info, Severity::Info, Severity::Info]);
    }

    #[test]
    fn availability_messages_carry_the_install_hint() {
        let opts = NucleiOptions { binary: Some(PathBuf::from("/definitely/not/nuclei")), ..Default::default() };
        let e = availability(&opts).unwrap_err();
        assert!(e.contains("brew install nuclei"), "{e}");
    }
}
