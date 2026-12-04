//! Two more read-only recon tools, both in-scope (every request goes through the `ScopedClient`):
//!
//! * **CORS probe**: a few `Origin` variants (arbitrary, `null`, suffix/prefix look-alikes of the host, plain
//!   `http://` of an https host) sent to `/` and `/api`. It reads `Access-Control-Allow-*` only, never tries
//!   to use a granted permission. Judging is pure and unit-tested.
//! * **Favicon hash**: fetch the site's icon and compute the Shodan-style MurmurHash3 so the same icon can be
//!   searched for elsewhere (other hosts of yours that you forgot, or a vendor product behind the login).
//!
//! Hashing and judging are pure; the two `*_recon` functions are the only I/O.

use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::client::ScopedClient;
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::scope::HostEntry;

pub const ID: &str = "recon";

// ---- CORS probe --------------------------------------------------------------------------------------------

const CORS_PATHS: &[&str] = &["/", "/api"];

#[derive(Debug, Clone, Serialize)]
pub struct CorsRow {
    pub path: String,
    /// `arbitrary`, `null`, `suffix`, `prefix` or `http`.
    pub kind: String,
    pub origin: String,
    pub acao: Option<String>,
    pub credentials: bool,
    /// `reflected`, `wildcard` or `not allowed`.
    pub verdict: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CorsRecon {
    pub rows: Vec<CorsRow>,
    pub errors: Vec<String>,
}

/// The `Origin` values to try for `host`: (kind, origin).
pub fn probe_origins(host: &str, https: bool) -> Vec<(&'static str, String)> {
    let mut v = vec![
        ("arbitrary", "https://vulnpilot.probe".to_string()),
        ("null", "null".to_string()),
        // host as a prefix of an attacker domain: defeats `startsWith` / unanchored-end checks
        ("suffix", format!("https://{host}.vulnpilot.probe")),
        // attacker text before the host: defeats `endsWith` / unanchored-start checks
        ("prefix", format!("https://vulnpilot-{host}")),
    ];
    if https {
        v.push(("http", format!("http://{host}")));
    }
    v
}

/// What the response says about this origin: `reflected` (echoed back), `wildcard` (`*`) or `not allowed`.
pub fn cors_verdict(origin: &str, acao: Option<&str>) -> &'static str {
    match acao.map(str::trim) {
        Some(v) if v == origin => "reflected",
        Some("*") => "wildcard",
        _ => "not allowed",
    }
}

/// Findings from the probe rows. The arbitrary-origin + credentials case reuses the scan check's id and
/// title so running recon and a scan never produce two copies of the same issue.
pub fn cors_findings(entry: &HostEntry, rows: &[CorsRow]) -> Vec<Finding> {
    let mut out = Vec::new();
    for r in rows.iter().filter(|r| r.verdict == "reflected") {
        let (id, title, sev, why) = match (r.kind.as_str(), r.credentials) {
            ("arbitrary", true) => (crate::checks::cors::ID, "CORS allows any origin with credentials", Severity::High, "reflects any Origin and allows credentials"),
            ("null", true) => (ID_CORS, "CORS trusts the null origin with credentials", Severity::High, "trusts `Origin: null` (sandboxed iframes and data: pages send it) and allows credentials"),
            ("suffix", true) => (ID_CORS, "CORS origin check can be bypassed (host as prefix of another domain)", Severity::High, "accepts an attacker-registrable look-alike of this host and allows credentials"),
            ("suffix", false) => (ID_CORS, "CORS origin check can be bypassed (host as prefix of another domain)", Severity::Low, "accepts an attacker-registrable look-alike of this host (no credentials, so only unauthenticated data is readable)"),
            ("prefix", true) => (ID_CORS, "CORS origin check can be bypassed (host as suffix of another domain)", Severity::High, "accepts an attacker-registrable look-alike of this host and allows credentials"),
            ("prefix", false) => (ID_CORS, "CORS origin check can be bypassed (host as suffix of another domain)", Severity::Low, "accepts an attacker-registrable look-alike of this host (no credentials, so only unauthenticated data is readable)"),
            ("http", true) => (ID_CORS, "CORS trusts the plain-http origin of an https site", Severity::Medium, "trusts http://this-host with credentials, so anyone who can tamper with http traffic can read authenticated responses"),
            _ => continue,
        };
        out.push(Finding::new(
            id,
            title,
            sev,
            Tier::Passive,
            entry.hostname(),
            r.path.clone(),
            Evidence::new(
                format!("GET {} (Origin: {})", r.path, r.origin),
                format!("Access-Control-Allow-Origin: {}; credentials allowed: {}. The server {why}.", r.acao.as_deref().unwrap_or("-"), if r.credentials { "yes" } else { "no" }),
                None,
            ),
            "Compare the Origin against an allowlist of exact, trusted origins (full string match, https only). Never reflect the request Origin or trust `null`, and never combine * with credentials. Add `Vary: Origin`.",
        ));
    }
    out
}

const ID_CORS: &str = "cors-probe";

pub async fn cors_recon(client: &ScopedClient, entry: &HostEntry) -> (CorsRecon, Vec<Finding>) {
    let mut rep = CorsRecon::default();
    let https = entry.base_url().scheme() == "https";
    for path in CORS_PATHS {
        let Ok(url) = entry.base_url().join(path) else { continue };
        for (kind, origin) in probe_origins(entry.hostname(), https) {
            if client.is_stopped() {
                return (rep.clone(), cors_findings(entry, &rep.rows));
            }
            match client.get_with_headers(&url, ID, &[("Origin", &origin)]).await {
                Ok(resp) => {
                    let acao = resp.header("access-control-allow-origin").map(str::to_string);
                    let credentials = resp.header("access-control-allow-credentials").is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
                    let verdict = cors_verdict(&origin, acao.as_deref()).to_string();
                    rep.rows.push(CorsRow { path: (*path).to_string(), kind: kind.to_string(), origin, acao, credentials, verdict });
                }
                Err(e) => {
                    rep.errors.push(format!("GET {path}: {e}"));
                    break; // this path is unreachable: do not hammer it with the other origins
                }
            }
        }
    }
    let findings = cors_findings(entry, &rep.rows);
    (rep, findings)
}

// ---- favicon hash ------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct FaviconInfo {
    pub url: String,
    pub found: bool,
    pub status: Option<u16>,
    pub bytes: usize,
    pub content_type: Option<String>,
    /// Shodan / FOFA style MurmurHash3 of the base64 icon.
    pub mmh3: Option<i32>,
    pub sha256: Option<String>,
    /// Ready-to-paste search for finding other hosts that serve the same icon.
    pub shodan_query: Option<String>,
    pub note: Option<String>,
}

/// MurmurHash3 x86 32-bit.
pub fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        let mut k = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = chunks.remainder();
    let mut k1 = 0u32;
    for (i, b) in tail.iter().enumerate().rev() {
        k1 ^= u32::from(*b) << (8 * i);
    }
    if !tail.is_empty() {
        k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k1;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^ (h >> 16)
}

/// Standard base64 with a newline after every 76 characters and at the end, which is what Shodan hashes
/// (Python's `base64.encodebytes`).
pub fn base64_mime(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut raw = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        raw.push(T[(n >> 18) as usize & 63] as char);
        raw.push(T[(n >> 12) as usize & 63] as char);
        raw.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        raw.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    let mut out = String::new();
    for line in raw.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(line).unwrap_or(""));
        out.push('\n');
    }
    out
}

/// The Shodan `http.favicon.hash` value for an icon.
pub fn favicon_hash(data: &[u8]) -> i32 {
    murmur3_32(base64_mime(data).as_bytes(), 0) as i32
}

static ICON_LINK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)<link\b[^>]*\brel=["'][^"']*\bicon\b[^"']*["'][^>]*>"#).unwrap());
static HREF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\bhref=["']([^"']+)["']"#).unwrap());

/// The icon href the home page declares, if any.
pub fn declared_icon(html: &str) -> Option<String> {
    let tag = ICON_LINK.find(html)?.as_str();
    HREF.captures(tag).map(|c| c[1].to_string())
}

pub fn favicon_info(url: &str, status: u16, content_type: Option<&str>, body: &[u8]) -> FaviconInfo {
    let mut f = FaviconInfo { url: url.to_string(), status: Some(status), bytes: body.len(), content_type: content_type.map(str::to_string), ..Default::default() };
    // an HTML 200 "soft 404" is not an icon
    let looks_html = content_type.is_some_and(|c| c.to_ascii_lowercase().contains("text/html"));
    if !(200..300).contains(&status) || body.is_empty() || looks_html {
        f.note = Some(if looks_html { "the server answered with a web page, not an icon".into() } else { format!("no icon (HTTP {status})") });
        return f;
    }
    let h = favicon_hash(body);
    f.found = true;
    f.mmh3 = Some(h);
    f.sha256 = Some(Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect());
    f.shodan_query = Some(format!("http.favicon.hash:{h}"));
    f
}

pub async fn favicon_recon(client: &ScopedClient, entry: &HostEntry, home: Option<&str>) -> FaviconInfo {
    let base = entry.base_url();
    let mut candidates = Vec::new();
    if let Some(href) = home.and_then(declared_icon) {
        if let Ok(u) = base.join(&href) {
            // only a same-host icon: a CDN-hosted one is out of scope and is never fetched
            if client.in_scope(&u) {
                candidates.push(u);
            }
        }
    }
    if let Ok(u) = base.join("/favicon.ico") {
        if !candidates.contains(&u) {
            candidates.push(u);
        }
    }
    let mut last = FaviconInfo { note: Some("no icon found".into()), ..Default::default() };
    for u in candidates {
        match client.get(&u, ID).await {
            Ok(r) => {
                let info = favicon_info(u.as_str(), r.status, r.header("content-type"), &r.body);
                if info.found {
                    return info;
                }
                last = info;
            }
            Err(e) => last = FaviconInfo { url: u.to_string(), note: Some(e.to_string()), ..Default::default() },
        }
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(kind: &str, verdict: &str, creds: bool) -> CorsRow {
        CorsRow { path: "/".into(), kind: kind.into(), origin: "o".into(), acao: Some("o".into()), credentials: creds, verdict: verdict.into() }
    }
    fn entry() -> HostEntry {
        crate::scope::Scope::from_yaml_str("rate_limit_per_sec: 10\nhosts:\n  - host: app.example.com\n    scheme: https\n").unwrap().find_host("app.example.com").unwrap().clone()
    }

    #[test]
    fn murmur3_matches_reference_vectors() {
        assert_eq!(murmur3_32(b"", 0), 0);
        assert_eq!(murmur3_32(b"hello", 0), 613_153_351);
        assert_eq!(murmur3_32(b"test", 0) as i32, -1_167_338_989);
    }

    #[test]
    fn mime_base64_matches_python_encodebytes() {
        assert_eq!(base64_mime(b"hello"), "aGVsbG8=\n");
        assert_eq!(base64_mime(b"hi"), "aGk=\n");
        let long = base64_mime(&[0u8; 100]);
        assert_eq!(long.lines().next().unwrap().len(), 76);
        assert!(long.ends_with('\n'));
    }

    #[test]
    fn probe_origins_look_like_the_known_bypasses() {
        let o = probe_origins("app.example.com", true);
        let get = |k: &str| o.iter().find(|(kind, _)| *kind == k).map(|(_, v)| v.clone());
        assert_eq!(get("null").as_deref(), Some("null"));
        assert_eq!(get("suffix").as_deref(), Some("https://app.example.com.vulnpilot.probe"));
        assert_eq!(get("prefix").as_deref(), Some("https://vulnpilot-app.example.com"));
        assert_eq!(get("http").as_deref(), Some("http://app.example.com"));
        assert!(probe_origins("a.test", false).iter().all(|(k, _)| *k != "http"), "no downgrade probe for an http site");
    }

    #[test]
    fn verdicts() {
        assert_eq!(cors_verdict("x", Some("x")), "reflected");
        assert_eq!(cors_verdict("x", Some(" * ")), "wildcard");
        assert_eq!(cors_verdict("x", Some("y")), "not allowed");
        assert_eq!(cors_verdict("x", None), "not allowed");
    }

    #[test]
    fn findings_follow_the_credentials_rule() {
        let e = entry();
        assert!(cors_findings(&e, &[row("null", "reflected", false)]).is_empty(), "null without credentials is fine");
        assert!(cors_findings(&e, &[row("arbitrary", "not allowed", true)]).is_empty());
        let f = cors_findings(&e, &[row("null", "reflected", true), row("suffix", "reflected", false), row("http", "reflected", true)]);
        assert_eq!(f.iter().map(|x| x.severity).collect::<Vec<_>>(), vec![Severity::High, Severity::Low, Severity::Medium]);
        let a = cors_findings(&e, &[row("arbitrary", "reflected", true)]);
        assert_eq!(a[0].check_id, crate::checks::cors::ID, "shares identity with the scan check, so no duplicate");
    }

    #[test]
    fn favicon_info_rejects_soft_404_and_hashes_real_icons() {
        let soft = favicon_info("u", 200, Some("text/html; charset=utf-8"), b"<html>not found</html>");
        assert!(!soft.found && soft.note.is_some());
        assert!(!favicon_info("u", 404, None, b"x").found);
        let ok = favicon_info("u", 200, Some("image/x-icon"), b"hello");
        assert!(ok.found);
        assert_eq!(ok.mmh3, Some(murmur3_32(b"aGVsbG8=\n", 0) as i32));
        assert_eq!(ok.shodan_query.as_deref(), Some(format!("http.favicon.hash:{}", ok.mmh3.unwrap()).as_str()));
        assert_eq!(ok.sha256.as_deref().map(str::len), Some(64));
    }

    #[test]
    fn declared_icon_is_read_from_the_link_tag() {
        assert_eq!(declared_icon(r#"<head><link rel="shortcut icon" type="image/png" href="/static/f.png"></head>"#).as_deref(), Some("/static/f.png"));
        assert_eq!(declared_icon(r#"<link href='/x.ico' rel='icon'>"#).as_deref(), Some("/x.ico"));
        assert_eq!(declared_icon(r#"<link rel="stylesheet" href="/a.css">"#), None);
    }
}
