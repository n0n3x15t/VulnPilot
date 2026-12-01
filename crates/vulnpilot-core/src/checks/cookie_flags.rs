//! `cookie-flags`: inspect `Set-Cookie` for missing Secure / HttpOnly / SameSite, and flag a session
//! cookie whose value looks static or low-entropy (human-readable, contains `admin`/`session`
//! verbatim, or Shannon entropy below a threshold). Cookie values are never put in evidence.

use std::sync::LazyLock;

use async_trait::async_trait;
use regex::Regex;

use crate::check::{Check, CheckContext};
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::util::shannon_entropy;

pub struct CookieFlags;

pub const ID: &str = "cookie-flags";
/// Bits per character below which a readable value is considered guessable.
pub const LOW_ENTROPY_BITS: f64 = 3.2;

static SESSION_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(sess|sid|auth|token|login|jwt|connect\.sid|phpsessid)").unwrap());
static READABLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_\-\.]{4,}$").unwrap());

#[derive(Debug, PartialEq)]
pub struct ParsedCookie {
    pub name: String,
    pub value_len: usize,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
}

pub fn parse_set_cookie(raw: &str) -> Option<ParsedCookie> {
    let mut parts = raw.split(';');
    let (name, value) = parts.next()?.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut c = ParsedCookie { name: name.to_string(), value_len: value.trim().chars().count(), secure: false, http_only: false, same_site: None };
    for attr in parts {
        let attr = attr.trim();
        let (k, v) = attr.split_once('=').unwrap_or((attr, ""));
        match k.to_ascii_lowercase().as_str() {
            "secure" => c.secure = true,
            "httponly" => c.http_only = true,
            "samesite" => c.same_site = Some(v.trim().to_string()),
            _ => {}
        }
    }
    Some(c)
}

pub fn is_session_like(name: &str) -> bool {
    SESSION_NAME.is_match(name)
}

#[derive(Debug, PartialEq)]
pub enum WeakValue {
    ContainsWord(&'static str),
    LowEntropy(u32),
    SmallNumber,
}

/// Looks static / guessable? Only meaningful for session-like cookies.
pub fn weak_value(value: &str) -> Option<WeakValue> {
    let lower = value.to_ascii_lowercase();
    for w in ["admin", "session", "guest", "anonymous", "test"] {
        if lower.contains(w) && value.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)) {
            return Some(WeakValue::ContainsWord(w));
        }
    }
    if READABLE.is_match(value) {
        let e = shannon_entropy(value);
        if e < LOW_ENTROPY_BITS {
            return Some(WeakValue::LowEntropy((e * 10.0).round() as u32));
        }
    }
    if !value.is_empty() && value.len() < 12 && value.chars().all(|c| c.is_ascii_digit()) {
        return Some(WeakValue::SmallNumber);
    }
    None
}

pub struct CookieIssue {
    pub name: String,
    pub session_like: bool,
    pub missing: Vec<String>,
    pub weak: Option<WeakValue>,
}

/// Pure analysis of one `Set-Cookie` header. `https`: Secure is only demanded over HTTPS.
pub fn analyze(raw: &str, https: bool) -> Option<CookieIssue> {
    let c = parse_set_cookie(raw)?;
    let session_like = is_session_like(&c.name);
    let mut missing = Vec::new();
    if https && !c.secure {
        missing.push("Secure".to_string());
    }
    if !c.http_only {
        missing.push("HttpOnly".to_string());
    }
    match c.same_site.as_deref() {
        None => missing.push("SameSite".to_string()),
        Some(v) if v.eq_ignore_ascii_case("none") && !c.secure => missing.push("SameSite=None requires Secure".to_string()),
        _ => {}
    }
    let weak = if session_like {
        // value was not kept in ParsedCookie on purpose; re-extract just for the heuristic
        raw.split(';').next().and_then(|p| p.split_once('=')).and_then(|(_, v)| weak_value(v.trim()))
    } else {
        None
    };
    if missing.is_empty() && weak.is_none() {
        return None;
    }
    Some(CookieIssue { name: c.name, session_like, missing, weak })
}

#[async_trait]
impl Check for CookieFlags {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Passive
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let url = ctx.url("/");
        let resp = match ctx.client.get(&url, ID).await {
            Ok(r) => r,
            Err(e) => {
                ctx.warn(ID, format!("GET / failed: {e}"));
                return vec![];
            }
        };
        let https = resp.url.scheme() == "https";
        let mut findings = Vec::new();
        for raw in resp.header_all("set-cookie") {
            if parse_set_cookie(raw).is_some_and(|c| is_session_like(&c.name)) {
                ctx.signal("session");
            }
            let Some(issue) = analyze(raw, https) else { continue };
            let value_len = parse_set_cookie(raw).map(|c| c.value_len).unwrap_or(0);

            let severity = match (&issue.weak, issue.session_like) {
                (Some(_), _) => Severity::High,
                (None, true) => Severity::Medium,
                (None, false) => Severity::Low,
            };
            let mut notes = Vec::new();
            if !issue.missing.is_empty() {
                notes.push(format!("missing attributes: {}", issue.missing.join(", ")));
            }
            let mut title = format!("Cookie '{}' is missing {}", issue.name, issue.missing.join("/"));
            if let Some(w) = &issue.weak {
                let why = match w {
                    WeakValue::ContainsWord(word) => format!("the value contains the word '{word}' verbatim"),
                    WeakValue::LowEntropy(e10) => format!("the value is human-readable with low entropy (~{}.{} bits/char)", e10 / 10, e10 % 10),
                    WeakValue::SmallNumber => "the value is a short number".to_string(),
                };
                notes.push(format!("session cookie value looks static or guessable: {why} (value not shown, {value_len} chars)"));
                title = if issue.missing.is_empty() {
                    format!("Session cookie '{}' has a static, guessable value", issue.name)
                } else {
                    format!("Session cookie '{}' is static/guessable and missing {}", issue.name, issue.missing.join("/"))
                };
            }

            let mut fixes = Vec::new();
            if !issue.missing.is_empty() {
                fixes.push("Set the cookie with `Secure; HttpOnly; SameSite=Lax` (or Strict).".to_string());
            }
            if issue.weak.is_some() {
                fixes.push("Issue random, unguessable session IDs (at least 128 bits from a CSPRNG), regenerate them at login, and bind them to server-side state or sign them. Never put roles or names in the value.".to_string());
            }

            findings.push(Finding::new(
                ID,
                title,
                severity,
                Tier::Passive,
                ctx.host_name(),
                format!("/ [cookie {}]", issue.name),
                Evidence::new(format!("GET {url}"), format!("Set-Cookie: {}=[value hidden]; {}", issue.name, notes.join("; ")), None),
                fixes.join(" "),
            ));
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_attributes_case_insensitively() {
        let c = parse_set_cookie("sid=abc123; Path=/; SECURE; httponly; SameSite=Lax").unwrap();
        assert_eq!(c.name, "sid");
        assert!(c.secure && c.http_only);
        assert_eq!(c.same_site.as_deref(), Some("Lax"));
        assert!(parse_set_cookie("garbage").is_none());
        assert!(parse_set_cookie("=x").is_none());
    }

    #[test]
    fn static_admin_session_is_high_value_weak() {
        let i = analyze("session=admin_session; Path=/", false).unwrap();
        assert!(i.session_like);
        assert_eq!(i.weak, Some(WeakValue::ContainsWord("admin")));
        assert!(i.missing.contains(&"HttpOnly".to_string()) && i.missing.contains(&"SameSite".to_string()));
        assert!(!i.missing.contains(&"Secure".to_string()), "Secure is only demanded over https");
    }

    #[test]
    fn secure_demanded_over_https() {
        let i = analyze("sid=9f86d081884c7d659a2feaa0c55ad015; HttpOnly; SameSite=Lax", true).unwrap();
        assert_eq!(i.missing, vec!["Secure".to_string()]);
        assert!(i.weak.is_none(), "random hex must not be flagged weak");
    }

    #[test]
    fn well_formed_random_session_cookie_is_clean() {
        assert!(analyze("__Host-sid=9f86d081884c7d659a2feaa0c55ad015; Secure; HttpOnly; SameSite=Strict; Path=/", true).is_none());
    }

    #[test]
    fn value_heuristics() {
        assert_eq!(weak_value("admin"), Some(WeakValue::ContainsWord("admin")));
        assert!(matches!(weak_value("aaabbbccc"), Some(WeakValue::LowEntropy(_))));
        assert_eq!(weak_value("12345"), Some(WeakValue::SmallNumber));
        assert_eq!(weak_value("9f86d081884c7d659a2feaa0c55ad015"), None);
        assert_eq!(weak_value("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc"), None);
    }

    #[test]
    fn non_session_cookies_only_get_flag_findings() {
        let i = analyze("theme=dark; Path=/", false).unwrap();
        assert!(!i.session_like && i.weak.is_none());
    }

    #[test]
    fn samesite_none_without_secure_is_flagged() {
        let i = analyze("sid=9f86d081884c7d659a2feaa0c55ad015; HttpOnly; SameSite=None", false).unwrap();
        assert!(i.missing.iter().any(|m| m.contains("requires Secure")));
    }
}
