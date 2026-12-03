//! Local code checks: a read-only, offline scan of a directory on disk for committed secrets and risky
//! container / infrastructure configuration. Nothing here touches the network or the scope file — it only
//! reads files you point it at — so it is outside the host-scope machinery entirely.
//!
//! The analysis functions are pure and unit-tested; [`scan_dir`] is the bounded file walk around them.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::model::{Evidence, Finding, Severity, Tier};

/// Directories never descended into (noise, vendored code, build output, VCS internals).
const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "dist", "build", "vendor", ".venv", "venv", "__pycache__", ".next", ".cargo", ".terraform"];
/// Only files up to this size are read (a secret lives in source, not a 50 MB blob).
const MAX_FILE: u64 = 2 * 1024 * 1024;
const MAX_FILES: usize = 20_000;

#[derive(Debug, Clone, Default, Serialize)]
pub struct CodeReport {
    pub root: String,
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

/// Secret patterns (name, regex). The match is the token; it is reported by name and redacted in evidence.
static SECRETS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        ("AWS access key id", Regex::new(r"AKIA[0-9A-Z]{16}").unwrap()),
        ("AWS secret access key", Regex::new(r#"(?i)aws_secret_access_key\s*[:=]\s*['"]?[A-Za-z0-9/+]{40}"#).unwrap()),
        ("Google API key", Regex::new(r"AIza[0-9A-Za-z_\-]{35}").unwrap()),
        ("Slack token", Regex::new(r"xox[baprs]-[0-9A-Za-z-]{10,}").unwrap()),
        ("Stripe live key", Regex::new(r"sk_live_[0-9A-Za-z]{20,}").unwrap()),
        ("GitHub token", Regex::new(r"gh[pousr]_[0-9A-Za-z]{30,}").unwrap()),
        ("Private key block", Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----").unwrap()),
        ("Generic secret assignment", Regex::new(r#"(?i)(?:password|passwd|secret|api[_-]?key|token|access[_-]?key)\s*[:=]\s*['"][^'"\s]{8,}['"]"#).unwrap()),
    ]
});

/// Scan one line of a config file by its filename role; returns findings' (title, sev, note, fix).
pub fn analyse_dockerfile_line(line: &str) -> Option<(&'static str, Severity, String, &'static str)> {
    let l = line.trim();
    let low = l.to_ascii_lowercase();
    if low.starts_with("from ") && (low.ends_with(":latest") || !low.contains(':')) && !low.contains(" as ") {
        return Some(("Unpinned base image", Severity::Low, format!("`{l}` uses a floating tag; builds are not reproducible and may pull a changed image"), "Pin the base image to a specific version or digest."));
    }
    if low.starts_with("add ") && (low.contains("http://") || low.contains("https://")) {
        return Some(("ADD from a URL", Severity::Low, format!("`{l}` downloads over the network at build time (no checksum)"), "Use COPY for local files, or download and verify a checksum explicitly."));
    }
    if low.contains("curl ") && (low.contains("| sh") || low.contains("| bash") || low.contains("|sh") || low.contains("|bash")) {
        return Some(("Pipe-to-shell install", Severity::Medium, format!("`{l}` pipes a downloaded script straight into a shell"), "Download, inspect and pin the installer, then run it."));
    }
    if low.starts_with("run ") && low.contains("--privileged") {
        return Some(("Privileged build step", Severity::Medium, format!("`{l}` runs privileged"), "Remove --privileged; grant only the capabilities needed."));
    }
    None
}

/// Compose / IaC risky lines.
pub fn analyse_iac_line(line: &str) -> Option<(&'static str, Severity, String, &'static str)> {
    let l = line.trim();
    let low = l.to_ascii_lowercase();
    if low.starts_with("privileged:") && low.contains("true") {
        return Some(("Privileged container", Severity::High, "`privileged: true` gives the container full host access".into(), "Remove privileged mode; add only the specific capabilities required."));
    }
    if low.contains("0.0.0.0:") {
        return Some(("Service bound to all interfaces", Severity::Medium, format!("`{l}` binds to 0.0.0.0 (reachable from any network)"), "Bind to 127.0.0.1 unless the service must be externally reachable."));
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn redact_finding(check: &str, title: &str, sev: Severity, host: &str, rel: &str, line_no: usize, note: String, snippet: Option<&str>, fix: &str) -> Finding {
    Finding::new(check, title, sev, Tier::Passive, host, format!("{rel}:{line_no}"), Evidence::new(format!("{rel}:{line_no}"), note, snippet), fix)
}

fn filename_role(path: &Path) -> Role {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
    if name == "dockerfile" || name.starts_with("dockerfile.") || name.ends_with(".dockerfile") {
        Role::Dockerfile
    } else if name.ends_with(".tf") || name.ends_with(".tfvars") || (name.contains("compose") && (name.ends_with(".yml") || name.ends_with(".yaml"))) || name.ends_with(".tfstate") {
        Role::Iac
    } else {
        Role::Source
    }
}

#[derive(PartialEq)]
enum Role {
    Dockerfile,
    Iac,
    Source,
}

/// Scan a file's text content. Pure; used by [`scan_dir`] and directly in tests.
pub fn scan_text(host: &str, rel: &str, role_is_dockerfile: bool, role_is_iac: bool, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if line.len() > 2000 {
            continue; // minified / data line
        }
        for (name, re) in SECRETS.iter() {
            if let Some(m) = re.find(line) {
                out.push(redact_finding("code-secret", &format!("Secret in code: {name}"), Severity::High, host, rel, n, format!("a {name} appears in {rel}"), Some(m.as_str()), "Remove the secret from the repository, rotate it, and load it from a secret store or environment at runtime."));
                break; // one secret finding per line is enough
            }
        }
        if role_is_dockerfile {
            if let Some((title, sev, note, fix)) = analyse_dockerfile_line(line) {
                out.push(redact_finding("code-docker", title, sev, host, rel, n, note, None, fix));
            }
        }
        if role_is_iac {
            if let Some((title, sev, note, fix)) = analyse_iac_line(line) {
                out.push(redact_finding("code-iac", title, sev, host, rel, n, note, None, fix));
            }
        }
    }
    out
}

/// Walk `root` (bounded) and scan every readable text file.
pub fn scan_dir(root: &Path) -> std::io::Result<CodeReport> {
    let host = root.file_name().and_then(|s| s.to_str()).unwrap_or("local").to_string();
    let mut report = CodeReport { root: root.display().to_string(), ..Default::default() };
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            if report.files_scanned >= MAX_FILES {
                report.notes.push(format!("stopped after {MAX_FILES} files"));
                return Ok(report);
            }
            let path = entry.path();
            let ft = match entry.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_symlink() {
                continue; // don't follow symlinks out of the tree
            }
            if ft.is_dir() {
                let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !SKIP_DIRS.contains(&name) {
                    stack.push(path);
                }
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.len() > MAX_FILE || meta.len() == 0 {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else { continue };
            if bytes.iter().take(8000).any(|&b| b == 0) {
                continue; // binary
            }
            let text = String::from_utf8_lossy(&bytes);
            report.files_scanned += 1;
            let role = filename_role(&path);
            let rel = path.strip_prefix(root).unwrap_or(&path).display().to_string();
            report.findings.extend(scan_text(&host, &rel, role == Role::Dockerfile, role == Role::Iac, &text));
        }
    }
    report.findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_found_and_redacted() {
        let f = scan_text("repo", "config.js", false, false, "const k = \"AKIAIOSFODNN7EXAMPLE\";\nok");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].check_id, "code-secret");
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].endpoint.ends_with(":1"));
        assert!(!f[0].evidence.snippet.as_deref().unwrap_or("").contains("AKIAIOSFODNN7EXAMPLE"), "raw key must be redacted");
    }

    #[test]
    fn dockerfile_checks() {
        assert!(analyse_dockerfile_line("FROM ubuntu:latest").unwrap().0 == "Unpinned base image");
        assert!(analyse_dockerfile_line("FROM ubuntu").unwrap().0 == "Unpinned base image");
        assert!(analyse_dockerfile_line("FROM ubuntu:22.04").is_none(), "pinned is fine");
        assert!(analyse_dockerfile_line("FROM ubuntu:22.04 AS build").is_none());
        assert!(analyse_dockerfile_line("RUN curl https://x/i.sh | bash").unwrap().1 == Severity::Medium);
    }

    #[test]
    fn iac_checks() {
        assert!(analyse_iac_line("privileged: true").unwrap().1 == Severity::High);
        assert!(analyse_iac_line("  - 0.0.0.0:5432:5432").unwrap().0 == "Service bound to all interfaces");
        assert!(analyse_iac_line("  - 127.0.0.1:5432:5432").is_none());
    }

    #[test]
    fn scan_dir_walks_and_skips_binary_and_vendor() {
        let dir = std::env::temp_dir().join(format!("vp-code-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("node_modules")).unwrap();
        std::fs::write(dir.join("app.py"), "token = \"ghp_0123456789012345678901234567890123\"\n").unwrap();
        std::fs::write(dir.join("Dockerfile"), "FROM python:latest\nUSER app\n").unwrap();
        std::fs::write(dir.join("node_modules/leak.js"), "sk_live_01234567890123456789012\n").unwrap();
        std::fs::write(dir.join("bin.dat"), [0u8, 1, 2, 3]).unwrap();
        let r = scan_dir(&dir).unwrap();
        assert!(r.findings.iter().any(|f| f.check_id == "code-secret" && f.endpoint.starts_with("app.py")));
        assert!(r.findings.iter().any(|f| f.check_id == "code-docker"));
        assert!(!r.findings.iter().any(|f| f.endpoint.contains("node_modules")), "vendor dir skipped");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
