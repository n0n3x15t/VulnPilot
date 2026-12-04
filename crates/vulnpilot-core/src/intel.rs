//! Passive public-record intelligence about a host you own: certificate-transparency logs (crt.sh), the
//! Wayback Machine and Common Crawl. They answer "what has the internet already recorded about my domain?",
//! such as forgotten subdomains and old URLs that looked sensitive.
//!
//! **Like RDAP ([`crate::rdap`]), this is a deliberate, documented exception to "only in-scope hosts".** These
//! are third-party archives, not your servers, so they cannot be in scope. The guard rails are the same:
//!
//! * **opt-in**: only runs when asked (`vulnpilot-cli intel <host>` or the Recon screen's Public records
//!   button), never during a scan or a normal recon;
//! * **narrow**: only for a host already in your scope file; CT is asked about its registrable domain, the
//!   web archives about the host itself; nothing else is ever sent;
//! * **nothing is fetched from what it finds**: names and URLs are listed, never contacted;
//! * **Tor-aware and fail-closed**, **bounded** (response size and entry caps) and **audit-logged**.
//!
//! Parsing and classification are pure and unit-tested; [`run`] is the only network code.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use anyhow::{anyhow, bail, Context, Result};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::audit::AuditLog;
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::scope::{HostEntry, Scope};

pub const ID: &str = "intel";

const MAX_BODY: usize = 12 * 1024 * 1024;
const MAX_NAMES: usize = 2000;
const MAX_URLS: usize = 5000;
const SHOW_URLS: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Certificate-transparency logs via crt.sh.
    Ct,
    /// Internet Archive CDX index.
    Wayback,
    /// Common Crawl index.
    CommonCrawl,
}

impl Source {
    pub const ALL: [Source; 3] = [Source::Ct, Source::Wayback, Source::CommonCrawl];
    pub fn parse(s: &str) -> Option<Source> {
        match s.to_ascii_lowercase().as_str() {
            "ct" | "crtsh" | "crt.sh" => Some(Source::Ct),
            "wayback" | "archive" => Some(Source::Wayback),
            "commoncrawl" | "cc" => Some(Source::CommonCrawl),
            _ => None,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Source::Ct => "crt.sh (certificate transparency)",
            Source::Wayback => "Wayback Machine",
            Source::CommonCrawl => "Common Crawl",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceResult {
    pub source: Source,
    pub label: &'static str,
    pub ok: bool,
    pub count: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistUrl {
    pub url: String,
    pub status: Option<u16>,
    pub source: Source,
    /// Why it looks worth a look (`None` = ordinary URL).
    pub why: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct IntelReport {
    pub host: String,
    pub domain: String,
    pub sources: Vec<SourceResult>,
    /// Every distinct host name seen in CT logs under the domain.
    pub names: Vec<String>,
    /// Names from CT that are NOT in your scope file (the ones you may have forgotten).
    pub unscoped: Vec<String>,
    pub wildcard_certs: usize,
    pub urls: Vec<HistUrl>,
    pub findings: Vec<Finding>,
}

// ---- certificate transparency ------------------------------------------------------------------------------

/// Distinct host names under `domain` from a crt.sh JSON array, lower-cased, `*.` stripped. Also returns how
/// many entries were wildcard names. Anything that is not a name under the domain is dropped.
pub fn parse_ct(body: &str, domain: &str) -> Result<(Vec<String>, usize)> {
    let v: Value = serde_json::from_str(body).context("crt.sh did not return JSON")?;
    let arr = v.as_array().ok_or_else(|| anyhow!("unexpected crt.sh response"))?;
    let suffix = format!(".{domain}");
    let mut names = BTreeSet::new();
    let mut wild = BTreeSet::new();
    for row in arr {
        let nv = row.get("name_value").and_then(Value::as_str).unwrap_or("");
        for raw in nv.lines() {
            let n = raw.trim().to_ascii_lowercase();
            let is_wild = n.starts_with("*.");
            let n = n.trim_start_matches("*.").to_string();
            if n.is_empty() || !(n == domain || n.ends_with(&suffix)) || !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
                continue;
            }
            if is_wild {
                wild.insert(n.clone());
            }
            names.insert(n);
            if names.len() >= MAX_NAMES {
                break;
            }
        }
    }
    Ok((names.into_iter().collect(), wild.len()))
}

const RISKY_LABELS: &[&str] = &[
    "admin", "internal", "intranet", "staging", "stage", "stg", "dev", "test", "uat", "qa", "preprod", "sandbox", "beta", "vpn", "jenkins", "gitlab", "git", "jira",
    "confluence", "grafana", "kibana", "prometheus", "sso", "backup", "old", "db", "mysql", "phpmyadmin", "ftp", "sftp", "debug", "demo",
];

/// Host names whose labels suggest a non-production or admin system.
pub fn risky_names(names: &[String], domain: &str) -> Vec<String> {
    names
        .iter()
        .filter(|n| {
            let prefix = n.strip_suffix(domain).unwrap_or(n);
            prefix.split(['.', '-']).any(|l| RISKY_LABELS.contains(&l))
        })
        .cloned()
        .collect()
}

// ---- web archives ------------------------------------------------------------------------------------------

static SENSITIVE_EXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\.(env|sql|bak|backup|old|orig|swp|zip|tar|tgz|gz|7z|rar|log|pem|key|p12|pfx|kdbx|dump|sqlite|db|conf|cfg|ini|ya?ml|htpasswd|htaccess)(\?|$)").unwrap()
});
static SENSITIVE_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(/\.git(/|$)|/\.svn(/|$)|wp-config|phpinfo|/phpmyadmin|/actuator|/server-status|/swagger|/api-docs|/admin(/|$|\?)|/console(/|$)|/debug(/|$)|/backup|id_rsa|credentials)").unwrap()
});
static SECRET_QUERY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)([?&](?:api[_-]?key|apikey|access[_-]?token|token|secret|password|passwd|pwd|auth|sessionid|session|key)=)([^&#]{6,})").unwrap()
});

/// Why a historical URL looks worth a look, or `None`.
pub fn classify_url(url: &str) -> Option<String> {
    if SECRET_QUERY.is_match(url) {
        return Some("a credential-like value in the query string".into());
    }
    if SENSITIVE_EXT.is_match(url) {
        return Some("a file type that often holds secrets or backups".into());
    }
    if SENSITIVE_PATH.is_match(url) {
        return Some("a path that is usually private or administrative".into());
    }
    None
}

/// Replace values of credential-like query parameters so a leaked token is never stored or shown.
pub fn scrub_url(url: &str) -> String {
    let s = SECRET_QUERY.replace_all(url, "${1}[redacted]").into_owned();
    s.chars().filter(|c| !c.is_control()).take(300).collect()
}

/// Wayback CDX `output=json`: an array of rows, the first being the header (`original`, `statuscode`, ...).
pub fn parse_wayback(body: &str) -> Result<Vec<(String, Option<u16>)>> {
    let v: Value = serde_json::from_str(body).context("the Wayback Machine did not return JSON")?;
    let rows = v.as_array().ok_or_else(|| anyhow!("unexpected Wayback response"))?;
    Ok(rows
        .iter()
        .skip(1)
        .filter_map(|r| {
            let r = r.as_array()?;
            Some((r.first()?.as_str()?.to_string(), r.get(1).and_then(Value::as_str).and_then(|s| s.parse().ok())))
        })
        .collect())
}

/// Common Crawl CDX: one JSON object per line with `url` and `status`.
pub fn parse_commoncrawl(body: &str) -> Vec<(String, Option<u16>)> {
    body.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .filter_map(|v| Some((v.get("url")?.as_str()?.to_string(), v.get("status").and_then(Value::as_str).and_then(|s| s.parse().ok()))))
        .collect()
}

/// The `cdx-api` endpoint of the newest crawl from Common Crawl's `collinfo.json`.
pub fn latest_commoncrawl_api(body: &str) -> Result<String> {
    let v: Value = serde_json::from_str(body).context("Common Crawl did not return JSON")?;
    v.as_array()
        .and_then(|a| a.first())
        .and_then(|c| c.get("cdx-api"))
        .and_then(Value::as_str)
        .filter(|u| u.starts_with("https://index.commoncrawl.org/"))
        .map(str::to_string)
        .ok_or_else(|| anyhow!("no Common Crawl index found"))
}

/// Merge, de-duplicate (by scrubbed URL) and rank: interesting URLs first.
pub fn rank_urls(mut raw: Vec<(String, Option<u16>, Source)>) -> Vec<HistUrl> {
    let mut seen = BTreeSet::new();
    let mut out: Vec<HistUrl> = Vec::new();
    for (u, status, source) in raw.drain(..) {
        let why = classify_url(&u);
        let url = scrub_url(&u);
        if seen.insert(url.clone()) {
            out.push(HistUrl { url, status, source, why });
        }
        if out.len() >= MAX_URLS {
            break;
        }
    }
    out.sort_by_key(|h| h.why.is_none());
    out
}

// ---- findings ----------------------------------------------------------------------------------------------

fn finding(check: &str, title: &str, sev: Severity, host: &str, note: String, snippet: Option<String>, fix: &str) -> Finding {
    Finding::new(check, title, sev, Tier::Passive, host, "/", Evidence::new(format!("public records for {host}"), note, snippet.as_deref()), fix)
}

/// Turn the collected records into (at most three) aggregate findings. Names are never one finding each.
pub fn findings_for(host: &str, domain: &str, unscoped: &[String], names: &[String], urls: &[HistUrl]) -> Vec<Finding> {
    let mut out = Vec::new();
    if !unscoped.is_empty() {
        let shown: Vec<&str> = unscoped.iter().take(30).map(String::as_str).collect();
        out.push(finding("intel-ct", "Host names under your domain that are not in your scope file", Severity::Info, host, format!("{} name(s) under {domain} appear in public certificate-transparency logs but are not in your scope file, so VulnPilot never checks them.", unscoped.len()), Some(shown.join("\n")), "Check each is intended and maintained. Add the live ones to your scope file so they are scanned; retire the rest and their DNS records."));
    }
    let risky = risky_names(names, domain);
    if !risky.is_empty() {
        let shown: Vec<&str> = risky.iter().take(30).map(String::as_str).collect();
        out.push(finding("intel-ct", "Non-production or admin host names are public", Severity::Low, host, format!("{} certificate name(s) suggest staging, admin or internal systems. Certificate transparency is public, so these names are visible to everyone.", risky.len()), Some(shown.join("\n")), "Make sure these systems are not exposed to the internet or are behind authentication, or use a wildcard certificate so the names are not published."));
    }
    let hot: Vec<&HistUrl> = urls.iter().filter(|u| u.why.is_some()).collect();
    if !hot.is_empty() {
        let creds = hot.iter().any(|u| u.why.as_deref().is_some_and(|w| w.starts_with("a credential")));
        let shown: Vec<String> = hot.iter().take(30).map(|u| format!("{} ({})", u.url, u.status.map(|s| s.to_string()).unwrap_or_else(|| "?".into()))).collect();
        out.push(finding(
            "intel-archive",
            if creds { "Credentials may be exposed in archived URLs" } else { "Sensitive-looking URLs in public web archives" },
            if creds { Severity::Medium } else { Severity::Info },
            host,
            format!("{} archived URL(s) for this host look sensitive. They are listed from the Wayback Machine / Common Crawl; VulnPilot did not request them.", hot.len()),
            Some(shown.join("\n")),
            if creds { "Treat any token or password that ever appeared in a URL as compromised and rotate it. Keep secrets out of query strings." } else { "Confirm each path is gone or protected. Old backups and config files can stay downloadable long after they were forgotten." },
        ));
    }
    out
}

// ---- network (the only I/O) ---------------------------------------------------------------------------------

async fn fetch(client: &reqwest::Client, url: &str, host: &str, path: &str, audit: &AuditLog) -> Result<String> {
    audit.record("GET", host, path, ID, "START (out-of-scope public-record lookup)");
    let mut resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => {
            audit.record("GET", host, path, ID, "ERROR");
            bail!("{host} request failed: {e}");
        }
    };
    let status = resp.status();
    if !status.is_success() {
        audit.record("GET", host, path, ID, &status.as_u16().to_string());
        bail!("{host} returned {status}");
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| anyhow!("reading {host}: {e}"))? {
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX_BODY {
            bail!("{host} response is larger than {} MB, ignored", MAX_BODY / 1024 / 1024);
        }
    }
    audit.record("GET", host, path, ID, &status.as_u16().to_string());
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn http() -> Result<reqwest::Client> {
    let b = reqwest::Client::builder().user_agent("VulnPilot-Intel").timeout(std::time::Duration::from_secs(60)).redirect(reqwest::redirect::Policy::limited(3));
    crate::tor::apply(b)?.build().context("building the public-records client")
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Ask the chosen public sources about `entry`. Refuses a host that is not in scope. One source failing never
/// hides the others: each reports its own error.
pub async fn run(scope: &Scope, entry: &HostEntry, sources: &[Source], audit: &AuditLog) -> Result<IntelReport> {
    if scope.find_host(entry.hostname()).is_none() {
        bail!("{} is not in the scope file: refusing to look it up", entry.hostname());
    }
    let host = entry.hostname();
    let domain = crate::rdap::registrable_domain(host);
    let client = http()?;
    let mut rep = IntelReport { host: host.to_string(), domain: domain.clone(), ..Default::default() };
    let mut raw_urls: Vec<(String, Option<u16>, Source)> = Vec::new();

    for &src in sources {
        let res: Result<usize> = async {
            match src {
                Source::Ct => {
                    let url = format!("https://crt.sh/?q={}&output=json", enc(&format!("%.{domain}")));
                    let body = fetch(&client, &url, "crt.sh", &format!("/?q=%.{domain}"), audit).await?;
                    let (names, wild) = parse_ct(&body, &domain)?;
                    rep.wildcard_certs = wild;
                    let n = names.len();
                    rep.names = names;
                    Ok(n)
                }
                Source::Wayback => {
                    let url = format!("https://web.archive.org/cdx/search/cdx?url={}/*&output=json&fl=original,statuscode&collapse=urlkey&limit={MAX_URLS}", enc(host));
                    let body = fetch(&client, &url, "web.archive.org", &format!("/cdx/search/cdx?url={host}/*"), audit).await?;
                    let rows = parse_wayback(&body)?;
                    let n = rows.len();
                    raw_urls.extend(rows.into_iter().map(|(u, s)| (u, s, Source::Wayback)));
                    Ok(n)
                }
                Source::CommonCrawl => {
                    let info = fetch(&client, "https://index.commoncrawl.org/collinfo.json", "index.commoncrawl.org", "/collinfo.json", audit).await?;
                    let api = latest_commoncrawl_api(&info)?;
                    let url = format!("{api}?url={}/*&output=json&fl=url,status&limit=2000", enc(host));
                    let body = fetch(&client, &url, "index.commoncrawl.org", &format!("/cdx?url={host}/*"), audit).await?;
                    let rows = parse_commoncrawl(&body);
                    let n = rows.len();
                    raw_urls.extend(rows.into_iter().map(|(u, s)| (u, s, Source::CommonCrawl)));
                    Ok(n)
                }
            }
        }
        .await;
        rep.sources.push(match res {
            Ok(count) => SourceResult { source: src, label: src.label(), ok: true, count, error: None },
            Err(e) => SourceResult { source: src, label: src.label(), ok: false, count: 0, error: Some(e.to_string()) },
        });
    }

    let in_scope: BTreeSet<String> = scope.hosts.iter().map(|h| h.hostname().to_ascii_lowercase()).collect();
    rep.unscoped = rep.names.iter().filter(|n| !in_scope.contains(*n)).cloned().collect();
    rep.urls = rank_urls(raw_urls);
    rep.findings = findings_for(host, &domain, &rep.unscoped, &rep.names, &rep.urls);
    rep.urls.truncate(SHOW_URLS);
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_names_are_deduped_lowercased_and_confined_to_the_domain() {
        let body = r#"[
          {"name_value":"A.Example.com\n*.example.com"},
          {"name_value":"a.example.com"},
          {"name_value":"staging-api.example.com"},
          {"name_value":"evil.com\nexample.com.evil.com\nbad name.example.com"}
        ]"#;
        let (names, wild) = parse_ct(body, "example.com").unwrap();
        assert_eq!(names, vec!["a.example.com", "example.com", "staging-api.example.com"]);
        assert_eq!(wild, 1);
        assert!(parse_ct("<html>", "example.com").is_err());
        assert!(parse_ct("{}", "example.com").is_err());
    }

    #[test]
    fn risky_names_look_at_labels_not_substrings() {
        let names: Vec<String> = ["www.example.com", "staging.example.com", "api-dev.example.com", "address.example.com", "vpn.eu.example.com", "example.com"].iter().map(|s| s.to_string()).collect();
        let r = risky_names(&names, "example.com");
        assert_eq!(r, vec!["staging.example.com", "api-dev.example.com", "vpn.eu.example.com"]);
    }

    #[test]
    fn urls_are_classified_and_secrets_scrubbed() {
        assert!(classify_url("https://a.test/backup.sql").is_some());
        assert!(classify_url("https://a.test/.git/config").is_some());
        assert!(classify_url("https://a.test/wp-config.php.bak").is_some());
        assert!(classify_url("https://a.test/about").is_none());
        let u = "https://a.test/api?token=abcdef123456&x=1";
        assert!(classify_url(u).unwrap().starts_with("a credential"));
        let s = scrub_url(u);
        assert!(!s.contains("abcdef123456") && s.contains("token=[redacted]") && s.contains("x=1"), "{s}");
        assert_eq!(scrub_url("https://a.test/x\u{1b}[2J"), "https://a.test/x[2J");
    }

    #[test]
    fn wayback_and_commoncrawl_parse() {
        let wb = r#"[["original","statuscode"],["https://a.test/","200"],["https://a.test/old.zip","404"]]"#;
        assert_eq!(parse_wayback(wb).unwrap(), vec![("https://a.test/".to_string(), Some(200)), ("https://a.test/old.zip".to_string(), Some(404))]);
        assert!(parse_wayback("nope").is_err());
        let cc = "{\"url\":\"https://a.test/x\",\"status\":\"301\"}\nnoise\n{\"url\":\"https://a.test/y\"}\n";
        assert_eq!(parse_commoncrawl(cc), vec![("https://a.test/x".to_string(), Some(301)), ("https://a.test/y".to_string(), None)]);
        let info = r#"[{"id":"CC-MAIN-2026-10","cdx-api":"https://index.commoncrawl.org/CC-MAIN-2026-10-index"}]"#;
        assert_eq!(latest_commoncrawl_api(info).unwrap(), "https://index.commoncrawl.org/CC-MAIN-2026-10-index");
        assert!(latest_commoncrawl_api(r#"[{"cdx-api":"https://evil.test/x"}]"#).is_err(), "only Common Crawl's own host is accepted");
    }

    #[test]
    fn ranking_dedupes_and_puts_interesting_first() {
        let r = rank_urls(vec![
            ("https://a.test/about".into(), Some(200), Source::Wayback),
            ("https://a.test/db.sql".into(), Some(200), Source::Wayback),
            ("https://a.test/about".into(), Some(200), Source::CommonCrawl),
        ]);
        assert_eq!(r.len(), 2);
        assert!(r[0].why.is_some() && r[1].why.is_none());
    }

    #[test]
    fn findings_are_aggregated_and_credentials_raise_severity() {
        let names: Vec<String> = vec!["staging.example.com".into(), "www.example.com".into()];
        let unscoped = vec!["staging.example.com".to_string()];
        let urls = rank_urls(vec![("https://example.com/x?password=hunter2hunter2".into(), Some(200), Source::Wayback)]);
        let f = findings_for("example.com", "example.com", &unscoped, &names, &urls);
        assert_eq!(f.len(), 3);
        assert!(f.iter().any(|x| x.severity == Severity::Medium && x.title.contains("Credentials")));
        assert!(f.iter().all(|x| !x.evidence.snippet.clone().unwrap_or_default().contains("hunter2")));
        assert!(findings_for("example.com", "example.com", &[], &[], &[]).is_empty());
    }

    #[tokio::test]
    async fn an_out_of_scope_host_is_refused_before_any_request() {
        let scope = Scope::from_yaml_str("rate_limit_per_sec: 10\nhosts:\n  - host: app.example.com\n    scheme: https\n").unwrap();
        let other = Scope::from_yaml_str("rate_limit_per_sec: 10\nhosts:\n  - host: other.test\n    scheme: https\n").unwrap();
        let entry = other.find_host("other.test").unwrap().clone();
        let audit = AuditLog::open(None).unwrap();
        let err = run(&scope, &entry, &Source::ALL, &audit).await.unwrap_err();
        assert!(err.to_string().contains("not in the scope file"));
    }
}
