//! The deeper recon analyses. All of them are pure functions over data VulnPilot already received
//! (the home page response and its TLS certificate): they never send a request of their own.
//! Untrusted input: everything here comes from the target, so values are length-capped and the UI shows
//! them as text only.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use time::OffsetDateTime;
use url::Url;

fn cap(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

// ---- TLS certificate -------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct TlsRecon {
    pub subject: String,
    pub issuer: String,
    /// DNS names the certificate covers. Listed only: VulnPilot never contacts names outside the scope file.
    pub sans: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub days_left: i64,
    pub self_signed: bool,
    /// The scanned host name is covered by the certificate.
    pub name_match: bool,
    pub signature: String,
    pub key: String,
    pub serial: String,
    /// Problems worth a look (expiring soon, name mismatch, weak key...).
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

fn sig_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.11" => "SHA-256 with RSA".into(),
        "1.2.840.113549.1.1.12" => "SHA-384 with RSA".into(),
        "1.2.840.113549.1.1.13" => "SHA-512 with RSA".into(),
        "1.2.840.113549.1.1.5" => "SHA-1 with RSA (weak)".into(),
        "1.2.840.113549.1.1.10" => "RSA-PSS".into(),
        "1.2.840.10045.4.3.2" => "ECDSA with SHA-256".into(),
        "1.2.840.10045.4.3.3" => "ECDSA with SHA-384".into(),
        "1.2.840.10045.4.3.4" => "ECDSA with SHA-512".into(),
        "1.3.101.112" => "Ed25519".into(),
        other => other.to_string(),
    }
}

/// Does certificate name `pattern` (possibly `*.example.com`) cover `host`?
pub fn name_matches(pattern: &str, host: &str) -> bool {
    let (p, h) = (pattern.to_ascii_lowercase(), host.to_ascii_lowercase());
    match p.strip_prefix("*.") {
        Some(rest) => h.split_once('.').map(|(first, tail)| !first.is_empty() && tail == rest).unwrap_or(false),
        None => p == h,
    }
}

/// Read a DER certificate. `now` is passed in so tests are stable.
pub fn parse_cert(der: &[u8], host: &str, now: OffsetDateTime) -> TlsRecon {
    use x509_parser::prelude::*;
    let mut t = TlsRecon::default();
    let cert = match X509Certificate::from_der(der) {
        Ok((_, c)) => c,
        Err(e) => {
            t.errors.push(format!("unreadable certificate: {e}"));
            return t;
        }
    };
    t.subject = cap(&cert.subject().to_string(), 200);
    t.issuer = cap(&cert.issuer().to_string(), 200);
    t.self_signed = cert.subject() == cert.issuer();
    let nb = cert.validity().not_before.to_datetime();
    let na = cert.validity().not_after.to_datetime();
    let fmt = |d: OffsetDateTime| format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day());
    t.not_before = fmt(nb);
    t.not_after = fmt(na);
    t.days_left = (na - now).whole_days();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::DNSName(d) = n {
                if t.sans.len() < 100 {
                    t.sans.push(cap(d, 120));
                }
            }
        }
    }
    let cn: Vec<String> = cert.subject().iter_common_name().filter_map(|c| c.as_str().ok()).map(|s| cap(s, 120)).collect();
    let host_name = host.split(':').next().unwrap_or(host);
    t.name_match = t.sans.iter().chain(cn.iter()).any(|n| name_matches(n, host_name));
    t.signature = sig_name(&cert.signature_algorithm.algorithm.to_id_string());
    t.key = match cert.public_key().parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(k)) => format!("RSA {} bits", k.key_size()),
        Ok(x509_parser::public_key::PublicKey::EC(k)) => format!("EC {} bits", k.key_size()),
        Ok(other) => format!("{other:?}").chars().take(40).collect(),
        Err(_) => "unknown".into(),
    };
    t.serial = cap(&cert.raw_serial_as_string(), 80);

    if t.days_left < 0 {
        t.warnings.push(format!("expired {} days ago", -t.days_left));
    } else if t.days_left < 21 {
        t.warnings.push(format!("expires in {} days", t.days_left));
    }
    if !t.name_match {
        t.warnings.push(format!("does not cover {host_name}"));
    }
    if t.self_signed {
        t.warnings.push("self-signed".into());
    }
    if t.signature.contains("SHA-1") {
        t.warnings.push("SHA-1 signature".into());
    }
    if let Some(bits) = t.key.strip_prefix("RSA ").and_then(|r| r.split(' ').next()).and_then(|b| b.parse::<u32>().ok()) {
        if bits < 2048 {
            t.warnings.push(format!("RSA key only {bits} bits"));
        }
    }
    t
}

// ---- security headers, graded ------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct HeaderCheck {
    pub name: String,
    /// `good`, `weak`, `missing` or `info`.
    pub status: String,
    pub value: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct HeadersRecon {
    /// A to F, from the important headers only.
    pub grade: String,
    pub checks: Vec<HeaderCheck>,
}

fn hc(name: &str, status: &str, value: Option<&str>, note: &str) -> HeaderCheck {
    HeaderCheck { name: name.into(), status: status.into(), value: value.map(|v| cap(v, 300)), note: note.into() }
}

/// Grade the response's security headers. `headers` are (lower-case name, value) pairs.
pub fn analyse_headers(headers: &[(String, String)], https: bool) -> HeadersRecon {
    let get = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    let mut checks = Vec::new();
    let mut problems = 0;

    // HSTS
    match (https, get("strict-transport-security")) {
        (false, _) => checks.push(hc("strict-transport-security", "info", None, "not applicable over plain http")),
        (true, None) => {
            problems += 1;
            checks.push(hc("strict-transport-security", "missing", None, "browsers may be downgraded to http"));
        }
        (true, Some(v)) => {
            let age = v.to_ascii_lowercase().split(';').find_map(|p| p.trim().strip_prefix("max-age=").and_then(|n| n.trim_matches('"').parse::<u64>().ok())).unwrap_or(0);
            if age < 15_552_000 {
                problems += 1;
                checks.push(hc("strict-transport-security", "weak", Some(v), "max-age under 180 days"));
            } else {
                checks.push(hc("strict-transport-security", "good", Some(v), if v.contains("includeSubDomains") { "long max-age, covers subdomains" } else { "long max-age" }));
            }
        }
    }
    // CSP
    let csp = get("content-security-policy");
    match csp {
        None => {
            problems += 1;
            checks.push(hc("content-security-policy", "missing", None, "no limit on where scripts may load from"));
        }
        Some(v) => {
            let l = v.to_ascii_lowercase();
            let weak: Vec<&str> = [("'unsafe-inline'", "unsafe-inline"), ("'unsafe-eval'", "unsafe-eval")].iter().filter(|(k, _)| l.contains(k)).map(|(_, n)| *n).collect();
            let wildcard = l.split(';').any(|d| {
                let d = d.trim();
                (d.starts_with("script-src") || d.starts_with("default-src")) && d.split_whitespace().skip(1).any(|t| t == "*")
            });
            if !weak.is_empty() || wildcard {
                problems += 1;
                let mut why: Vec<String> = weak.iter().map(|w| format!("allows {w}")).collect();
                if wildcard {
                    why.push("scripts from any host".into());
                }
                checks.push(hc("content-security-policy", "weak", Some(v), &why.join(", ")));
            } else {
                checks.push(hc("content-security-policy", "good", Some(v), "present"));
            }
        }
    }
    // framing
    let fa = csp.map(|c| c.to_ascii_lowercase().contains("frame-ancestors")).unwrap_or(false);
    match get("x-frame-options") {
        Some(v) => checks.push(hc("x-frame-options", "good", Some(v), "framing restricted")),
        None if fa => checks.push(hc("x-frame-options", "good", None, "covered by CSP frame-ancestors")),
        None => {
            problems += 1;
            checks.push(hc("x-frame-options", "missing", None, "page can be framed (clickjacking)"));
        }
    }
    match get("x-content-type-options") {
        Some(v) if v.trim().eq_ignore_ascii_case("nosniff") => checks.push(hc("x-content-type-options", "good", Some(v), "nosniff")),
        Some(v) => {
            problems += 1;
            checks.push(hc("x-content-type-options", "weak", Some(v), "should be nosniff"));
        }
        None => {
            problems += 1;
            checks.push(hc("x-content-type-options", "missing", None, "browsers may guess content types"));
        }
    }
    match get("referrer-policy") {
        Some(v) if v.to_ascii_lowercase().contains("unsafe-url") => checks.push(hc("referrer-policy", "weak", Some(v), "full URLs leak to other sites")),
        Some(v) => checks.push(hc("referrer-policy", "good", Some(v), "set")),
        None => checks.push(hc("referrer-policy", "info", None, "not set (browser default applies)")),
    }
    match get("permissions-policy") {
        Some(v) => checks.push(hc("permissions-policy", "good", Some(v), "set")),
        None => checks.push(hc("permissions-policy", "info", None, "not set")),
    }
    for (n, label) in [("cross-origin-opener-policy", "COOP"), ("cross-origin-resource-policy", "CORP")] {
        match get(n) {
            Some(v) => checks.push(hc(n, "good", Some(v), label)),
            None => checks.push(hc(n, "info", None, "not set")),
        }
    }
    for n in ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"] {
        if let Some(v) = get(n) {
            let versioned = v.chars().any(|c| c.is_ascii_digit());
            checks.push(hc(n, if versioned { "weak" } else { "info" }, Some(v), if versioned { "discloses a software version" } else { "discloses software" }));
        }
    }
    let grade = match problems {
        0 => "A",
        1 => "B",
        2 => "C",
        3 => "D",
        _ => "F",
    };
    HeadersRecon { grade: grade.into(), checks }
}

// ---- cookies ---------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CookieInfo {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
    /// Has Expires/Max-Age (kept on disk), as opposed to a session cookie.
    pub persistent: bool,
    pub domain: Option<String>,
}

/// Cookie attributes from `Set-Cookie` values. The VALUE is never kept.
pub fn parse_cookies(set_cookies: &[&str]) -> Vec<CookieInfo> {
    let mut out: Vec<CookieInfo> = Vec::new();
    for raw in set_cookies.iter().take(50) {
        let mut parts = raw.split(';');
        let Some(name) = parts.next().and_then(|nv| nv.split('=').next()).map(|n| cap(n.trim(), 64)).filter(|n| !n.is_empty()) else { continue };
        let mut c = CookieInfo { name, secure: false, http_only: false, same_site: None, persistent: false, domain: None };
        for a in parts {
            let a = a.trim();
            let (k, v) = a.split_once('=').map(|(k, v)| (k.trim(), Some(v.trim()))).unwrap_or((a, None));
            match k.to_ascii_lowercase().as_str() {
                "secure" => c.secure = true,
                "httponly" => c.http_only = true,
                "samesite" => c.same_site = v.map(|v| cap(v, 10)),
                "expires" | "max-age" => c.persistent = true,
                "domain" => c.domain = v.map(|v| cap(v, 100)),
                _ => {}
            }
        }
        if !out.iter().any(|o| o.name == c.name) {
            out.push(c);
        }
    }
    out
}

// ---- CDN / WAF -------------------------------------------------------------------------------------------------

/// Edge networks recognisable from response headers.
pub fn detect_edge(headers: &[(String, String)]) -> Vec<String> {
    let has = |n: &str| headers.iter().any(|(k, _)| k == n);
    let val = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.to_ascii_lowercase()).unwrap_or_default();
    let server = val("server");
    let via = val("via");
    let mut out = Vec::new();
    let mut add = |c: bool, name: &str| {
        if c && !out.iter().any(|x: &String| x == name) {
            out.push(name.to_string());
        }
    };
    add(has("cf-ray") || server.contains("cloudflare"), "Cloudflare");
    add(has("x-amz-cf-id") || via.contains("cloudfront"), "Amazon CloudFront");
    add(server.contains("akamai") || has("x-akamai-transformed"), "Akamai");
    add(has("x-fastly-request-id") || via.contains("varnish") && has("x-served-by"), "Fastly");
    add(has("x-sucuri-id") || server.contains("sucuri"), "Sucuri WAF");
    add(has("x-vercel-id"), "Vercel");
    add(has("x-nf-request-id"), "Netlify");
    add(has("x-azure-ref"), "Azure Front Door");
    add(server.contains("gws") || server.contains("google frontend"), "Google Front End");
    add(has("x-iinfo") || has("x-cdn") && val("x-cdn").contains("imperva"), "Imperva");
    out
}

// ---- the page itself -------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct FormInfo {
    pub action: String,
    pub method: String,
    pub inputs: usize,
    pub password: bool,
    pub file_upload: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScriptInfo {
    pub src: String,
    pub third_party: bool,
    /// Has a Subresource Integrity hash.
    pub integrity: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PageRecon {
    pub forms: Vec<FormInfo>,
    pub scripts: Vec<ScriptInfo>,
    pub inline_scripts: usize,
    pub iframes: Vec<String>,
    /// Same-site paths linked from the page. Listed only, never fetched.
    pub internal_paths: Vec<String>,
    pub internal_links: usize,
    /// Other sites the page links to or loads from. Listed only, never contacted.
    pub external_hosts: Vec<String>,
    pub notes: Vec<String>,
}

static FORM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").unwrap());
static ATTR_ACTION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\baction\s*=\s*["']([^"']*)["']"#).unwrap());
static ATTR_METHOD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\bmethod\s*=\s*["']?([a-z]+)"#).unwrap());
static INPUT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)<(input|textarea|select)\b[^>]*>").unwrap());
static PASSWORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<input\b[^>]*type\s*=\s*["']?password"#).unwrap());
static FILE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<input\b[^>]*type\s*=\s*["']?file"#).unwrap());
static SCRIPT_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)<script\b([^>]*)>").unwrap());
static SRC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\bsrc\s*=\s*["']([^"']+)["']"#).unwrap());
static IFRAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["']"#).unwrap());
static HREF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<(?:a|link)\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']"#).unwrap());

fn same_site(u: &Url, base: &Url) -> bool {
    u.host_str() == base.host_str() && u.port_or_known_default() == base.port_or_known_default()
}

/// Analyse the HTML of `base` (the page's final URL). Pure: nothing linked is fetched.
pub fn analyse_page(html: &str, base: &Url) -> PageRecon {
    let mut p = PageRecon::default();
    for f in FORM.captures_iter(html).take(30) {
        let attrs = &f[1];
        let body = &f[2];
        let action_raw = ATTR_ACTION.captures(attrs).map(|c| c[1].to_string()).unwrap_or_default();
        let action = match base.join(&action_raw) {
            Ok(u) if same_site(&u, base) => cap(u.path(), 200),
            Ok(u) => cap(u.as_str(), 200),
            Err(_) => cap(&action_raw, 200),
        };
        p.forms.push(FormInfo {
            action: if action.is_empty() { "(this page)".into() } else { action },
            method: ATTR_METHOD.captures(attrs).map(|c| c[1].to_ascii_uppercase()).unwrap_or_else(|| "GET".into()),
            inputs: INPUT.find_iter(body).count(),
            password: PASSWORD.is_match(body),
            file_upload: FILE.is_match(body),
        });
    }
    let mut external: BTreeSet<String> = BTreeSet::new();
    for s in SCRIPT_TAG.captures_iter(html) {
        let attrs = &s[1];
        match SRC.captures(attrs) {
            Some(src) => {
                if p.scripts.len() >= 60 {
                    continue;
                }
                let Ok(u) = base.join(&src[1]) else { continue };
                let third = !same_site(&u, base);
                if third {
                    if let Some(h) = u.host_str() {
                        external.insert(h.to_ascii_lowercase());
                    }
                }
                p.scripts.push(ScriptInfo { src: cap(if third { u.as_str() } else { u.path() }, 200), third_party: third, integrity: attrs.to_ascii_lowercase().contains("integrity=") });
            }
            None => p.inline_scripts += 1,
        }
    }
    for f in IFRAME.captures_iter(html).take(20) {
        if let Ok(u) = base.join(&f[1]) {
            if !same_site(&u, base) {
                if let Some(h) = u.host_str() {
                    external.insert(h.to_ascii_lowercase());
                }
            }
            p.iframes.push(cap(u.as_str(), 200));
        }
    }
    let mut paths: BTreeSet<String> = BTreeSet::new();
    for h in HREF.captures_iter(html) {
        let raw = h[1].trim();
        if raw.starts_with("mailto:") || raw.starts_with("tel:") || raw.starts_with("javascript:") || raw.starts_with("data:") {
            continue;
        }
        let Ok(u) = base.join(raw) else { continue };
        if !matches!(u.scheme(), "http" | "https") {
            continue;
        }
        if same_site(&u, base) {
            p.internal_links += 1;
            paths.insert(cap(u.path(), 200));
        } else if let Some(host) = u.host_str() {
            external.insert(host.to_ascii_lowercase());
        }
    }
    p.internal_paths = paths.into_iter().take(40).collect();
    p.external_hosts = external.into_iter().take(40).collect();

    let unprotected = p.scripts.iter().filter(|s| s.third_party && !s.integrity).count();
    if unprotected > 0 {
        p.notes.push(format!("{unprotected} third-party script(s) without an integrity hash: if that host is compromised, so is this page"));
    }
    if p.forms.iter().any(|f| f.password && base.scheme() == "http") {
        p.notes.push("a password form is served over plain http".into());
    }
    if p.forms.iter().any(|f| f.password && f.method == "GET") {
        p.notes.push("a password form uses GET: passwords end up in URLs and logs".into());
    }
    p
}

// ---- OpenID configuration ----------------------------------------------------------------------------------------

/// Summary of `/.well-known/openid-configuration` (issuer and which endpoints exist).
pub fn parse_openid(body: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else { return vec![] };
    let mut out = Vec::new();
    if let Some(i) = v.get("issuer").and_then(|i| i.as_str()) {
        out.push(format!("issuer {}", cap(i, 200)));
    }
    for k in ["authorization_endpoint", "token_endpoint", "userinfo_endpoint", "registration_endpoint", "end_session_endpoint"] {
        if let Some(e) = v.get(k).and_then(|e| e.as_str()) {
            out.push(format!("{k}: {}", cap(e, 200)));
        }
    }
    if v.get("registration_endpoint").is_some() {
        out.push("dynamic client registration is advertised: check it is meant to be public".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn wildcard_names_match_one_label_only() {
        assert!(name_matches("*.example.com", "app.example.com"));
        assert!(!name_matches("*.example.com", "example.com"));
        assert!(!name_matches("*.example.com", "a.b.example.com"));
        assert!(name_matches("Example.COM", "example.com"));
    }

    #[test]
    fn a_hardened_header_set_gets_an_a() {
        let r = analyse_headers(
            &h(&[
                ("strict-transport-security", "max-age=31536000; includeSubDomains"),
                ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "strict-origin-when-cross-origin"),
            ]),
            true,
        );
        assert_eq!(r.grade, "A", "{:#?}", r.checks);
        assert!(r.checks.iter().any(|c| c.name == "x-frame-options" && c.status == "good"), "frame-ancestors covers it");
    }

    #[test]
    fn missing_and_weak_headers_lower_the_grade_with_reasons() {
        let r = analyse_headers(&h(&[("content-security-policy", "script-src * 'unsafe-inline'"), ("server", "nginx/1.18.0"), ("strict-transport-security", "max-age=600")]), true);
        assert_eq!(r.grade, "F");
        let csp = r.checks.iter().find(|c| c.name == "content-security-policy").unwrap();
        assert_eq!(csp.status, "weak");
        assert!(csp.note.contains("unsafe-inline") && csp.note.contains("any host"));
        assert!(r.checks.iter().any(|c| c.name == "strict-transport-security" && c.status == "weak"));
        assert!(r.checks.iter().any(|c| c.name == "server" && c.note.contains("version")));
        let plain = analyse_headers(&[], false);
        assert!(plain.checks.iter().any(|c| c.name == "strict-transport-security" && c.status == "info"), "HSTS does not apply to http");
    }

    #[test]
    fn cookie_flags_are_read_and_values_dropped() {
        let c = parse_cookies(&["sid=SECRET123; Path=/; Secure; HttpOnly; SameSite=Lax", "theme=dark; Max-Age=3600", "sid=again"]);
        assert_eq!(c.len(), 2);
        assert!(c[0].secure && c[0].http_only && c[0].same_site.as_deref() == Some("Lax") && !c[0].persistent);
        assert!(!c[1].secure && c[1].persistent);
        assert!(!format!("{c:?}").contains("SECRET123"));
    }

    #[test]
    fn edge_networks_are_recognised() {
        assert_eq!(detect_edge(&h(&[("cf-ray", "x"), ("server", "cloudflare")])), vec!["Cloudflare"]);
        assert_eq!(detect_edge(&h(&[("x-amz-cf-id", "x")])), vec!["Amazon CloudFront"]);
        assert!(detect_edge(&h(&[("server", "nginx")])).is_empty());
    }

    #[test]
    fn the_page_is_mapped_without_fetching_anything() {
        let base = Url::parse("https://app.test/").unwrap();
        let html = r#"<html><form action="/login" method="post"><input name=u><input type="password" name=p></form>
            <form><input type=file name=f></form>
            <script src="/app.js"></script><script src="https://cdn.other.test/lib.js"></script>
            <script src="https://cdn.other.test/safe.js" integrity="sha384-x"></script><script>var a=1</script>
            <iframe src="https://maps.vendor.test/embed"></iframe>
            <a href="/about">a</a><a href="/about">b</a><a href="https://twitter.test/x">t</a><a href="mailto:x@y">m</a>"#;
        let p = analyse_page(html, &base);
        assert_eq!(p.forms.len(), 2);
        assert!(p.forms[0].password && p.forms[0].method == "POST" && p.forms[0].action == "/login" && p.forms[0].inputs == 2);
        assert!(p.forms[1].file_upload && p.forms[1].action == "/");
        assert_eq!(p.scripts.len(), 3);
        assert_eq!(p.inline_scripts, 1);
        assert_eq!(p.internal_paths, vec!["/about"]);
        assert_eq!(p.internal_links, 2);
        assert_eq!(p.external_hosts, vec!["cdn.other.test", "maps.vendor.test", "twitter.test"]);
        assert!(p.notes.iter().any(|n| n.contains("1 third-party script")));
    }

    #[test]
    fn openid_configuration_is_summarised() {
        let s = parse_openid(r#"{"issuer":"https://id.test","authorization_endpoint":"https://id.test/auth","registration_endpoint":"https://id.test/reg"}"#);
        assert!(s[0].starts_with("issuer"));
        assert!(s.iter().any(|l| l.contains("dynamic client registration")));
        assert!(parse_openid("<html>").is_empty());
    }

    #[test]
    fn garbage_certificates_are_an_error_not_a_panic() {
        let t = parse_cert(b"not a certificate", "a.test", OffsetDateTime::now_utc());
        assert!(!t.errors.is_empty());
    }
}

#[cfg(test)]
mod cert_tests {
    use super::*;

    #[test]
    fn a_real_certificate_is_read_and_checked_against_the_host() {
        let ck = rcgen::generate_simple_self_signed(vec!["app.test".to_string(), "*.cdn.app.test".to_string()]).unwrap();
        let der = ck.cert.der().to_vec();
        let t = parse_cert(&der, "app.test:443", OffsetDateTime::now_utc());
        assert!(t.errors.is_empty(), "{:?}", t.errors);
        assert_eq!(t.sans, vec!["app.test", "*.cdn.app.test"]);
        assert!(t.name_match && t.self_signed);
        assert!(t.days_left > 300, "{}", t.days_left);
        assert!(t.key.starts_with("EC ") || t.key.starts_with("RSA"), "{}", t.key);
        assert!(t.warnings.iter().any(|w| w == "self-signed"));
        let other = parse_cert(&der, "other.test", OffsetDateTime::now_utc());
        assert!(!other.name_match && other.warnings.iter().any(|w| w.contains("does not cover other.test")));
        let later = parse_cert(&der, "app.test", OffsetDateTime::now_utc() + time::Duration::days(365 * 5000));
        assert!(later.warnings.iter().any(|w| w.starts_with("expired")));
    }
}
