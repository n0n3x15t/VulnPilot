//! Passive analysis of one recorded exchange. Pure: it only looks at what the browser and server already sent.
//! It runs on the raw (unredacted) data in memory, and its output never contains secret values.

use std::sync::LazyLock;

use regex::Regex;

use super::capture::Issue;
use crate::checks::{cors, verbose_errors};
use crate::model::Severity;
use crate::recon_extra::{analyse_headers, parse_cookies};
use crate::redact;

pub struct Exchange<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub status: u16,
    pub req_headers: &'a [(String, String)],
    pub resp_headers: &'a [(String, String)],
    /// Decoded response body text, if it is text.
    pub body: Option<&'a str>,
}

fn get<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn issue(check: &str, severity: Severity, title: impl Into<String>, detail: impl Into<String>, fix: &str, per_site: bool) -> Issue {
    Issue { check: check.into(), severity, title: title.into(), detail: detail.into(), fix: fix.into(), per_site }
}

static SESSIONISH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)sess|sid$|^sid|auth|token|jwt|login|remember|identity").unwrap());
static PASSWORD_FIELD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)"(password|passwd|password_hash|passwordhash|pwd_hash|hashed_password)"\s*:\s*"[^"]{4,}""#).unwrap());
static MIXED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<(?:script|iframe|img|link|source|video|audio)\b[^>]*\b(?:src|href)\s*=\s*["']http://"#).unwrap());
static PASSWORD_INPUT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<input\b[^>]*type\s*=\s*["']?password"#).unwrap());

pub fn content_kind(content_type: &str, path: &str) -> &'static str {
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("html") { "html" }
    else if ct.contains("json") { "json" }
    else if ct.contains("javascript") || path.ends_with(".js") { "js" }
    else if ct.contains("css") { "css" }
    else if ct.starts_with("image/") { "image" }
    else if ct.contains("font") { "font" }
    else if ct.contains("xml") { "xml" }
    else if ct.starts_with("text/") { "text" }
    else if ct.is_empty() { "—" }
    else { "other" }
}

pub fn analyse(x: &Exchange<'_>) -> Vec<Issue> {
    let mut out = Vec::new();
    let ct = get(x.resp_headers, "content-type").unwrap_or("");
    let kind = content_kind(ct, x.path);
    let https = x.scheme == "https";
    let body = x.body.unwrap_or("");

    // error details and stack traces
    if !body.is_empty() && (x.status >= 400 || kind == "json" || kind == "html") {
        let hits = verbose_errors::analyze(body);
        let labels: Vec<&str> = hits.iter().filter(|h| !h.label.starts_with("Secret")).map(|h| h.label).collect();
        if !labels.is_empty() {
            let sev = hits.iter().filter(|h| !h.label.starts_with("Secret")).map(|h| h.severity).min_by_key(|s| super::capture::sev_rank(*s)).unwrap_or(Severity::Medium);
            out.push(issue("traffic-errors", sev, "Error details in a response", format!("HTTP {}: {}.", x.status, labels.join(", ")), "Return a generic error to clients and log the details on the server only.", false));
        }
    }
    // secrets
    if !body.is_empty() && redact::has_secret_markers(body) {
        let s = redact::secret_summary(body);
        if !s.is_empty() {
            out.push(issue("traffic-secrets", Severity::Critical, "Secrets in a response", format!("{} (values not stored).", s.join("; ")), "Remove them from the response and rotate every exposed credential.", false));
        }
    }
    if kind == "json" && PASSWORD_FIELD.is_match(body) {
        out.push(issue("traffic-password-field", Severity::High, "API response includes a password or password hash", "A JSON field named like a password carries a value.", "Never send password fields (hashed or not) to clients; select the fields you return explicitly.", false));
    }
    // cookies
    for c in parse_cookies(&x.resp_headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie")).map(|(_, v)| v.as_str()).collect::<Vec<_>>()) {
        let session = SESSIONISH.is_match(&c.name);
        let mut missing = Vec::new();
        if https && !c.secure { missing.push("Secure"); }
        if session && !c.http_only { missing.push("HttpOnly"); }
        if c.same_site.is_none() { missing.push("SameSite"); }
        if !missing.is_empty() {
            let sev = if session && (missing.contains(&"Secure") || missing.contains(&"HttpOnly")) { Severity::Medium } else { Severity::Low };
            out.push(issue("traffic-cookies", sev, format!("Cookie '{}' without {}", c.name, missing.join(", ")), format!("Set by {} {}.", x.method, x.path), "Set Secure, HttpOnly (for anything scripts do not need) and SameSite=Lax or Strict.", true));
        }
    }
    // CORS
    if let Some(origin) = get(x.req_headers, "origin") {
        let own = format!("{}://{}", x.scheme, x.host);
        if !origin.eq_ignore_ascii_case(&own) && !origin.to_ascii_lowercase().starts_with(&format!("{own}:")) {
            match cors::analyze(origin, get(x.resp_headers, "access-control-allow-origin"), get(x.resp_headers, "access-control-allow-credentials")) {
                Some(cors::Misconfig::ReflectedWithCredentials) => out.push(issue("traffic-cors", Severity::High, "Another site's origin is allowed with credentials", format!("Origin {origin} was echoed back with Access-Control-Allow-Credentials: true."), "Allow only an explicit list of trusted origins.", false)),
                Some(cors::Misconfig::WildcardWithCredentials) => out.push(issue("traffic-cors", Severity::Medium, "CORS allows any origin with credentials", "Access-Control-Allow-Origin: * together with credentials.", "Allow only an explicit list of trusted origins.", false)),
                None => {}
            }
        }
    }
    // pages
    if kind == "html" && x.status == 200 {
        let h = analyse_headers(&x.resp_headers.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect::<Vec<_>>(), https);
        let missing: Vec<String> = h.checks.iter().filter(|c| (c.status == "missing" || c.status == "weak") && ["content-security-policy", "x-frame-options", "x-content-type-options", "strict-transport-security"].contains(&c.name.as_str())).map(|c| format!("{} ({})", c.name, c.status)).collect();
        if !missing.is_empty() {
            out.push(issue("traffic-headers", Severity::Low, "Pages are missing security headers", missing.join(", "), "Send these headers on every HTML response (most frameworks have one place to set them).", true));
        }
        if https && MIXED.is_match(body) {
            out.push(issue("traffic-mixed", Severity::Medium, "Secure page loads content over plain http", "An https page references http:// scripts, frames or media.", "Load every resource over https.", false));
        }
        if !https && PASSWORD_INPUT.is_match(body) {
            out.push(issue("traffic-plain-login", Severity::High, "Password form served over plain http", "Passwords typed here travel unencrypted.", "Serve the site over https only and redirect http to https.", false));
        }
    }
    if kind == "json" && x.status == 200 && !get(x.resp_headers, "x-content-type-options").is_some_and(|v| v.eq_ignore_ascii_case("nosniff")) {
        out.push(issue("traffic-nosniff", Severity::Low, "API responses without X-Content-Type-Options: nosniff", format!("e.g. {}", x.path), "Send X-Content-Type-Options: nosniff on every response.", true));
    }
    // personal responses that may be cached by shared caches
    let authed = get(x.req_headers, "cookie").is_some() || get(x.req_headers, "authorization").is_some();
    if authed && x.status == 200 && (kind == "html" || kind == "json") {
        let cc = get(x.resp_headers, "cache-control").unwrap_or("").to_ascii_lowercase();
        if !cc.contains("no-store") && !cc.contains("private") {
            out.push(issue("traffic-cache", Severity::Low, "Logged-in responses can be stored by shared caches", format!("e.g. {} has Cache-Control: {}", x.path, if cc.is_empty() { "(none)" } else { cc.as_str() }), "Send Cache-Control: no-store (or private) on responses that depend on who is logged in.", true));
        }
    }
    if x.path.ends_with(".map") && body.contains("\"mappings\"") {
        out.push(issue("traffic-sourcemap", Severity::Low, "Source map served", "Original source code can be rebuilt from it.", "Do not deploy .map files, or restrict them to developers.", false));
    }
    for n in ["server", "x-powered-by", "x-aspnet-version"] {
        if let Some(v) = get(x.resp_headers, n) {
            if v.chars().any(|c| c.is_ascii_digit()) {
                out.push(issue("traffic-version", Severity::Info, "Software version disclosed in headers", format!("{n}: {}", v.chars().take(80).collect::<String>()), "Remove version numbers from response headers.", true));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }
    fn run(req: &[(&str, &str)], resp: &[(&str, &str)], status: u16, path: &str, body: &str) -> Vec<Issue> {
        let (rq, rs) = (h(req), h(resp));
        analyse(&Exchange { method: "GET", scheme: "https", host: "app.test", path, status, req_headers: &rq, resp_headers: &rs, body: Some(body) })
    }
    fn checks(v: &[Issue]) -> Vec<&str> {
        v.iter().map(|i| i.check.as_str()).collect()
    }

    #[test]
    fn stack_traces_and_secrets_in_responses_are_found_without_storing_values() {
        let v = run(&[], &[("content-type", "application/json")], 500, "/api/x", "{\"trace\":\"Traceback (most recent call last)\"}\nDB_PASSWORD=hunter2hunter2\n");
        assert!(checks(&v).contains(&"traffic-errors") && checks(&v).contains(&"traffic-secrets"), "{v:?}");
        assert!(!format!("{v:?}").contains("hunter2"));
    }

    #[test]
    fn cookie_cors_cache_and_header_issues() {
        let v = run(
            &[("origin", "https://evil.test"), ("cookie", "sid=x")],
            &[("content-type", "text/html"), ("set-cookie", "sid=abc; Path=/"), ("access-control-allow-origin", "https://evil.test"), ("access-control-allow-credentials", "true"), ("server", "nginx/1.18.0")],
            200, "/account", "<html><script src=\"http://cdn.test/a.js\"></script></html>",
        );
        let c = checks(&v);
        for want in ["traffic-cookies", "traffic-cors", "traffic-cache", "traffic-headers", "traffic-mixed", "traffic-version"] {
            assert!(c.contains(&want), "missing {want}: {c:?}");
        }
        let cookie = v.iter().find(|i| i.check == "traffic-cookies").unwrap();
        assert_eq!(cookie.severity, Severity::Medium);
        assert!(cookie.title.contains("Secure") && cookie.title.contains("HttpOnly"));
    }

    #[test]
    fn a_clean_hardened_response_has_no_issues() {
        let v = run(
            &[("cookie", "sid=x")],
            &[("content-type", "text/html"), ("strict-transport-security", "max-age=31536000"), ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"), ("x-content-type-options", "nosniff"), ("cache-control", "private, no-store"), ("set-cookie", "sid=a; Secure; HttpOnly; SameSite=Lax")],
            200, "/account", "<html>ok</html>",
        );
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn same_origin_cors_is_not_an_issue_and_password_fields_are() {
        let v = run(&[("origin", "https://app.test")], &[("content-type", "application/json"), ("x-content-type-options", "nosniff"), ("access-control-allow-origin", "https://app.test"), ("access-control-allow-credentials", "true")], 200, "/api/users", r#"[{"email":"a@b","password_hash":"$2b$12$abcdef"}]"#);
        let c = checks(&v);
        assert!(!c.contains(&"traffic-cors") && c.contains(&"traffic-password-field"), "{c:?}");
    }
}
