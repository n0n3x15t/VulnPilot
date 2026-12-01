//! `exposed-files`: GET a wordlist of known-sensitive paths. A 200 alone is not enough (many sites
//! answer 200 to everything), so each path needs telltale content. Critical if the content carries
//! credential/secret markers, otherwise Medium. Secret values are never put in evidence.

use std::sync::LazyLock;

use async_trait::async_trait;
use regex::Regex;
use url::Url;

use super::endpoint_of;
use crate::check::{Check, CheckContext};
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::redact;

pub struct ExposedFiles;

pub const ID: &str = "exposed-files";
const MAX_SCRIPTS: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    GitConfig,
    EnvFile,
    PhpConfigBackup,
    LogFile,
    SourceMap,
    OpenApi,
    Health,
    ServerStatus,
}

impl Kind {
    fn what(self) -> &'static str {
        match self {
            Kind::GitConfig => "Git repository metadata",
            Kind::EnvFile => "environment file",
            Kind::PhpConfigBackup => "application config backup",
            Kind::LogFile => "debug/application log",
            Kind::SourceMap => "JavaScript source map",
            Kind::OpenApi => "API specification",
            Kind::Health => "health endpoint",
            Kind::ServerStatus => "web server status page",
        }
    }

    fn fix(self) -> &'static str {
        match self {
            Kind::GitConfig => "Remove the .git directory from the web root (deploy build artifacts, not the working tree) and block /.git* at the web server. Rotate any credentials stored in the repository config.",
            Kind::EnvFile => "Move .env outside the web root and deny access to dotfiles at the web server. Rotate every secret it contained.",
            Kind::PhpConfigBackup => "Delete backup/copy files from the web root, deny *.bak/*.save/*.old, and rotate the database credentials and salts.",
            Kind::LogFile => "Move logs outside the web root (or deny access to *.log) and disable WP_DEBUG_LOG/display in production. Rotate anything sensitive the log contains.",
            Kind::SourceMap => "Do not ship .map files to production, or restrict them to authenticated developers. Source maps expose original source code and internal paths.",
            Kind::OpenApi => "Require authentication for API specifications in production, or serve them only on an internal host.",
            Kind::Health => "Return a bare status code from public health endpoints; move detailed health/version output behind authentication or to an internal network.",
            Kind::ServerStatus => "Restrict /server-status to localhost or an admin network (Require local), or disable mod_status.",
        }
    }
}

/// Path-based probes (source maps are discovered from the homepage instead).
const PROBES: &[(&str, Kind)] = &[
    ("/.git/config", Kind::GitConfig),
    ("/.env", Kind::EnvFile),
    ("/wp-config.php.bak", Kind::PhpConfigBackup),
    ("/wp-config.php.save", Kind::PhpConfigBackup),
    ("/debug.log", Kind::LogFile),
    ("/wp-content/debug.log", Kind::LogFile),
    ("/openapi.json", Kind::OpenApi),
    ("/api/health", Kind::Health),
    ("/server-status", Kind::ServerStatus),
];

static ENV_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=").unwrap());
static LOG_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)PHP (?:Notice|Warning|Fatal error|Deprecated|Parse error)|Stack trace:|\[\d{2}-[A-Za-z]{3}-\d{4}|Traceback \(most recent call last\)|\bERROR\b.*\b(?:at|in) ").unwrap()
});
static SCRIPT_SRC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<script[^>]+src\s*=\s*["']([^"']+)["']"#).unwrap());

fn looks_like_html(body: &str) -> bool {
    let head = body.trim_start().get(..body.trim_start().len().min(256)).unwrap_or("").to_ascii_lowercase();
    head.starts_with("<!doctype html") || head.starts_with("<html") || head.contains("<head") || head.contains("<body")
}

/// Does `body` look like the file we asked for? (Guards against soft-404s that return 200 for everything.)
pub fn is_telltale(kind: Kind, body: &str) -> bool {
    match kind {
        Kind::GitConfig => body.contains("[core]") && (body.contains("repositoryformatversion") || body.contains("[remote")),
        Kind::EnvFile => !looks_like_html(body) && ENV_LINE.is_match(body),
        Kind::PhpConfigBackup => body.contains("DB_PASSWORD") || (body.contains("<?php") && body.contains("define(")),
        Kind::LogFile => !looks_like_html(body) && LOG_LINE.is_match(body),
        Kind::SourceMap => body.contains("\"mappings\"") && body.contains("\"sources\""),
        Kind::OpenApi => {
            let b = body.trim_start();
            b.starts_with('{') && (b.contains("\"openapi\"") || b.contains("\"swagger\""))
        }
        Kind::Health => {
            let b = body.trim_start();
            b.starts_with('{') && b.ends_with('}')
        }
        Kind::ServerStatus => body.contains("Apache Server Status") || body.contains("Server Version:"),
    }
}

pub struct Classified {
    pub severity: Severity,
    pub secrets: Vec<String>,
}

/// Critical when the content carries credential/secret markers, else Medium.
pub fn classify(body: &str) -> Classified {
    if redact::has_secret_markers(body) {
        Classified { severity: Severity::Critical, secrets: redact::secret_summary(body) }
    } else {
        Classified { severity: Severity::Medium, secrets: vec![] }
    }
}

/// `<script src>` URLs on the same host as `base` (third-party scripts are not ours to probe).
pub fn script_urls(base: &Url, html: &str) -> Vec<Url> {
    let mut out: Vec<Url> = Vec::new();
    for c in SCRIPT_SRC.captures_iter(html) {
        if let Ok(u) = base.join(&c[1]) {
            if u.host_str() == base.host_str() && u.port_or_known_default() == base.port_or_known_default() && !out.contains(&u) {
                out.push(u);
            }
        }
        if out.len() >= MAX_SCRIPTS {
            break;
        }
    }
    out
}

fn finding(ctx: &CheckContext, url: &Url, kind: Kind, body: &str, status: u16) -> Finding {
    let c = classify(body);
    let mut note = format!("HTTP {status} and the content matches a {}.", kind.what());
    if !c.secrets.is_empty() {
        note.push_str(&format!(" Secrets detected: {}.", c.secrets.join("; ")));
    }
    let title = match c.severity {
        Severity::Critical => format!("Exposed {} containing secrets", kind.what()),
        _ => format!("Exposed {}", kind.what()),
    };
    Finding::new(
        ID,
        title,
        c.severity,
        Tier::Passive,
        ctx.host_name(),
        endpoint_of(url),
        Evidence::new(format!("GET {url}"), note, Some(body)),
        kind.fix(),
    )
}

#[async_trait]
impl Check for ExposedFiles {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Passive
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        for (path, kind) in PROBES {
            let url = ctx.url(path);
            match ctx.client.get(&url, ID).await {
                Ok(r) if r.status == 200 => {
                    let body = r.text();
                    if is_telltale(*kind, &body) {
                        if matches!(kind, Kind::OpenApi | Kind::Health) {
                            ctx.signal("api");
                        }
                        findings.push(finding(ctx, &url, *kind, &body, r.status));
                    }
                }
                Ok(_) => {}
                Err(e) => ctx.warn(ID, format!("GET {path} failed: {e}")),
            }
        }

        // *.js.map, discovered from the homepage's script tags.
        let home = ctx.url("/");
        match ctx.client.get(&home, ID).await {
            Ok(r) if r.status < 400 => {
                for script in script_urls(&home, &r.text()) {
                    if !script.path().ends_with(".js") {
                        continue;
                    }
                    let Ok(map_url) = script.join(&format!("{}.map", script.path().rsplit('/').next().unwrap_or(""))) else { continue };
                    match ctx.client.get(&map_url, ID).await {
                        Ok(m) if m.status == 200 => {
                            let body = m.text();
                            if is_telltale(Kind::SourceMap, &body) {
                                findings.push(finding(ctx, &map_url, Kind::SourceMap, &body, m.status));
                            }
                        }
                        Ok(_) => {}
                        Err(e) => ctx.warn(ID, format!("GET {} failed: {e}", map_url.path())),
                    }
                }
            }
            Ok(_) => {}
            Err(e) => ctx.warn(ID, format!("GET / failed: {e}")),
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_file_needs_assignments_and_not_html() {
        assert!(is_telltale(Kind::EnvFile, "APP_NAME=demo\nDB_PASSWORD=x\n"));
        assert!(!is_telltale(Kind::EnvFile, "<!doctype html><html><body>a=b</body></html>"));
        assert!(!is_telltale(Kind::EnvFile, "Not found"));
    }

    #[test]
    fn git_config_needs_core_section() {
        assert!(is_telltale(Kind::GitConfig, "[core]\n\trepositoryformatversion = 0\n"));
        assert!(!is_telltale(Kind::GitConfig, "<html>[core]</html>"));
    }

    #[test]
    fn log_needs_log_shaped_lines() {
        assert!(is_telltale(Kind::LogFile, "[01-Dec-2026 10:00:00 UTC] PHP Warning: x"));
        assert!(!is_telltale(Kind::LogFile, "<html><body>PHP Warning</body></html>"));
        assert!(!is_telltale(Kind::LogFile, "hello world"));
    }

    #[test]
    fn source_map_openapi_health_status() {
        assert!(is_telltale(Kind::SourceMap, r#"{"version":3,"sources":["a.ts"],"mappings":"AAAA"}"#));
        assert!(is_telltale(Kind::OpenApi, r#"{"openapi":"3.0.0"}"#));
        assert!(!is_telltale(Kind::OpenApi, "<html></html>"));
        assert!(is_telltale(Kind::Health, r#"{"status":"ok"}"#));
        assert!(!is_telltale(Kind::Health, "OK"));
        assert!(is_telltale(Kind::ServerStatus, "<h1>Apache Server Status for x</h1>"));
    }

    #[test]
    fn php_config_backup() {
        assert!(is_telltale(Kind::PhpConfigBackup, "<?php\ndefine('DB_PASSWORD', 'x');"));
        assert!(!is_telltale(Kind::PhpConfigBackup, "<html>nope</html>"));
    }

    #[test]
    fn secrets_make_it_critical_and_are_summarized_not_echoed() {
        let c = classify("APP=demo\nDB_PASSWORD=hunter2hunter2\n");
        assert_eq!(c.severity, Severity::Critical);
        assert_eq!(c.secrets, vec!["DB_PASSWORD present (len 14)".to_string()]);
        let plain = classify("[01-Dec-2026 10:00:00 UTC] PHP Warning: Undefined variable");
        assert_eq!(plain.severity, Severity::Medium);
    }

    #[test]
    fn script_discovery_keeps_same_host_only_and_dedupes() {
        let base = Url::parse("http://app.test:8080/").unwrap();
        let html = r#"<script src="/a.js"></script><script src='a.js'></script>
            <script src="http://app.test:8080/b.js?v=1"></script>
            <script src="https://cdn.other.test/x.js"></script><script src="http://app.test:9999/y.js"></script>"#;
        let urls: Vec<String> = script_urls(&base, html).iter().map(|u| u.to_string()).collect();
        assert_eq!(urls, vec!["http://app.test:8080/a.js", "http://app.test:8080/b.js?v=1"]);
    }
}
