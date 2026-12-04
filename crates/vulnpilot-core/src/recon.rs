//! Recon tools: read-only information gathering about an in-scope host. Nothing here is a vulnerability
//! check and nothing is sent that a browser would not send: DNS lookups for the host's own names, a GET of
//! the home page, `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, and one OPTIONS request.
//!
//! The same guarantees as scans apply: every request goes through the `ScopedClient` (scope, rate limit,
//! audit log, stop flag) and every DNS name through `ScopedDns`. Redirects are walked one hop at a time so
//! the chain can be reported; a hop to an out-of-scope host is refused by the client and shown as such.
//!
//! Deliberately NOT here: subdomain brute-forcing, certificate-transparency lookups, port scanning and raw
//! TLS probing. Each would reach names or ports the scope file does not list.

use std::sync::LazyLock;

use regex::Regex;
use reqwest::Method;
use serde::Serialize;
use url::Url;

use crate::checks::software_fingerprint::{from_headers, from_html};
use crate::client::ScopedClient;
use crate::dns::ScopedDns;
use crate::scope::HostEntry;

pub const ID: &str = "recon";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tool {
    Dns,
    Http,
    Tls,
    Headers,
    Page,
    Files,
    Methods,
    /// Email authentication depth (SPF lookup count, DMARC strength, DKIM selectors).
    Email,
    /// Exposed API descriptions (OpenAPI/Swagger, GraphQL introspection).
    ApiSpec,
    /// Dangling-CNAME subdomain-takeover fingerprinting.
    Takeover,
    /// JavaScript analysis (old libraries, leaked secrets, endpoints).
    Js,
    /// CORS origin-validation probe (arbitrary, null, look-alike and http origins).
    Cors,
    /// Favicon MurmurHash3 (Shodan style) for finding the same site or product elsewhere.
    Favicon,
    /// Technology stack detection from the home response and the host's own DNS records (no extra request).
    Stack,
}

impl Tool {
    pub const ALL: [Tool; 14] = [Tool::Dns, Tool::Http, Tool::Tls, Tool::Headers, Tool::Page, Tool::Files, Tool::Methods, Tool::Email, Tool::ApiSpec, Tool::Takeover, Tool::Js, Tool::Cors, Tool::Favicon, Tool::Stack];
    pub fn parse(s: &str) -> Option<Tool> {
        match s.to_ascii_lowercase().as_str() {
            "dns" => Some(Tool::Dns),
            "http" => Some(Tool::Http),
            "files" => Some(Tool::Files),
            "methods" => Some(Tool::Methods),
            "tls" => Some(Tool::Tls),
            "headers" => Some(Tool::Headers),
            "page" => Some(Tool::Page),
            "email" => Some(Tool::Email),
            "apispec" | "api" => Some(Tool::ApiSpec),
            "takeover" => Some(Tool::Takeover),
            "js" => Some(Tool::Js),
            "cors" => Some(Tool::Cors),
            "favicon" => Some(Tool::Favicon),
            "stack" | "tech" => Some(Tool::Stack),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DnsRecon {
    pub addresses: Vec<String>,
    pub cname: Vec<String>,
    pub ns: Vec<String>,
    pub mx: Vec<String>,
    pub txt: Vec<String>,
    pub caa: Vec<String>,
    pub soa: Vec<String>,
    pub spf: Option<String>,
    pub dmarc: Option<String>,
    /// Mail transport security: MTA-STS, SMTP TLS reporting, BIMI (all TXT records under the host).
    pub mta_sts: Option<String>,
    pub tls_rpt: Option<String>,
    pub bimi: Option<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hop {
    pub url: String,
    pub status: u16,
    /// Where it pointed, if it redirected.
    pub location: Option<String>,
    /// The next hop was refused (out of scope) or the chain was cut.
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct HttpRecon {
    pub chain: Vec<Hop>,
    pub final_url: Option<String>,
    pub status: Option<u16>,
    pub title: Option<String>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub content_type: Option<String>,
    pub technologies: Vec<String>,
    pub cookies: Vec<String>,
    /// Security headers that ARE present (the scan's checks report the missing ones).
    pub security_headers: Vec<String>,
    /// CDN / WAF recognised from the headers.
    pub edge: Vec<String>,
    pub cookie_flags: Vec<crate::recon_extra::CookieInfo>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileRecon {
    pub path: String,
    pub found: bool,
    pub status: Option<u16>,
    pub summary: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MethodsRecon {
    pub allow: Vec<String>,
    /// Methods in `Allow` that change state; worth a look, not proof of a problem.
    pub risky: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReconReport {
    pub host: String,
    pub tools: Vec<Tool>,
    pub dns: Option<DnsRecon>,
    pub http: Option<HttpRecon>,
    pub tls: Option<crate::recon_extra::TlsRecon>,
    pub headers: Option<crate::recon_extra::HeadersRecon>,
    pub page: Option<crate::recon_extra::PageRecon>,
    pub files: Vec<FileRecon>,
    pub methods: Option<MethodsRecon>,
    #[serde(default)]
    pub email: Option<crate::recon_deep::EmailRecon>,
    #[serde(default)]
    pub api_spec: Vec<crate::recon_deep::ApiSpecHit>,
    #[serde(default)]
    pub takeover: Option<crate::recon_deep::TakeoverResult>,
    #[serde(default)]
    pub js: Option<crate::recon_deep::JsRecon>,
    #[serde(default)]
    pub cors: Option<crate::recon_intel::CorsRecon>,
    #[serde(default)]
    pub favicon: Option<crate::recon_intel::FaviconInfo>,
    #[serde(default)]
    pub stack: Option<crate::stack::StackReport>,
    /// Security issues these deeper tools found (the original recon tools report none).
    #[serde(default)]
    pub findings: Vec<crate::model::Finding>,
    /// Third-party scripts that appeared or changed since the last recon (from the page tool's script list).
    #[serde(default)]
    pub script_changes: Vec<crate::scriptwatch::ScriptChange>,
    pub stopped: bool,
}

// ---- pure analysis (unit-tested) ---------------------------------------------------------------------------

static TITLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
static SCRIPT_SRC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<script[^>]+src=["']([^"']+)["']"#).unwrap());
static SCRIPT_INLINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<script(?:\s[^>]*)?>(.*?)</script>").unwrap());

/// `<title>` text, whitespace-collapsed and capped. Untrusted: callers render it as text.
pub fn page_title(html: &str) -> Option<String> {
    let t = TITLE.captures(html)?[1].split_whitespace().collect::<Vec<_>>().join(" ");
    (!t.is_empty()).then(|| t.chars().take(160).collect())
}

pub fn spf_of(txt: &[String]) -> Option<String> {
    txt.iter().find(|t| t.to_ascii_lowercase().starts_with("v=spf1")).cloned()
}

pub fn dmarc_of(txt: &[String]) -> Option<String> {
    txt.iter().find(|t| t.to_ascii_lowercase().starts_with("v=dmarc1")).cloned()
}

const SECURITY_HEADERS: &[&str] = &[
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
];

pub fn present_security_headers(names: &[String]) -> Vec<String> {
    SECURITY_HEADERS.iter().filter(|h| names.iter().any(|n| n.eq_ignore_ascii_case(h))).map(|h| h.to_string()).collect()
}

/// Cookie names from `Set-Cookie` values (names only; values are never kept).
pub fn cookie_names(set_cookies: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = set_cookies.iter().filter_map(|c| c.split('=').next()).map(|n| n.trim().chars().take(64).collect()).filter(|n: &String| !n.is_empty()).collect();
    v.sort();
    v.dedup();
    v
}

/// robots.txt summary: disallowed paths (listed, never fetched) and sitemap URLs.
pub fn parse_robots(body: &str) -> Vec<String> {
    let mut disallow = Vec::new();
    let mut sitemaps = Vec::new();
    for line in body.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "disallow" if !v.is_empty() => disallow.push(v.to_string()),
            "sitemap" if !v.is_empty() => sitemaps.push(v.to_string()),
            _ => {}
        }
    }
    disallow.dedup();
    let mut out = vec![format!("{} disallowed path(s)", disallow.len())];
    out.extend(disallow.iter().take(25).map(|d| format!("disallow {d}")));
    out.extend(sitemaps.iter().take(5).map(|s| format!("sitemap {s}")));
    out
}

pub fn parse_sitemap(body: &str) -> Vec<String> {
    let n = body.matches("<loc>").count();
    let kind = if body.contains("<sitemapindex") { "sitemap index" } else { "urlset" };
    let mut out = vec![format!("{kind} with {n} <loc> entr{}", if n == 1 { "y" } else { "ies" })];
    out.extend(
        body.split("<loc>").skip(1).take(8).filter_map(|s| s.split("</loc>").next()).map(|u| u.trim().chars().take(200).collect::<String>()),
    );
    out
}

pub fn parse_security_txt(body: &str) -> Vec<String> {
    body.lines()
        .map(str::trim)
        .filter(|l| {
            let l = l.to_ascii_lowercase();
            ["contact:", "expires:", "policy:", "encryption:", "canonical:", "preferred-languages:"].iter().any(|k| l.starts_with(k))
        })
        .take(12)
        .map(|l| l.chars().take(200).collect())
        .collect()
}

pub fn parse_humans(body: &str) -> Vec<String> {
    body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("/*")).take(8).map(|l| l.chars().filter(|c| !c.is_control()).take(160).collect()).collect()
}

pub fn parse_allow(allow: &str) -> MethodsRecon {
    let mut m = MethodsRecon::default();
    for x in allow.split(',').map(|s| s.trim().to_ascii_uppercase()).filter(|s| !s.is_empty()) {
        if matches!(x.as_str(), "PUT" | "DELETE" | "PATCH" | "TRACE" | "CONNECT") {
            m.risky.push(x.clone());
        }
        if !m.allow.contains(&x) {
            m.allow.push(x);
        }
    }
    m
}

// ---- tools ---------------------------------------------------------------------------------------------------

pub async fn dns(dns: &ScopedDns, host: &str) -> DnsRecon {
    let mut r = DnsRecon::default();
    macro_rules! lookup {
        ($field:ident, $call:expr, $label:expr) => {
            match $call.await {
                Ok(v) => r.$field = v,
                Err(e) => r.errors.push(format!("{}: {e}", $label)),
            }
        };
    }
    match dns.ips(host, ID).await {
        Ok(v) => r.addresses = v.iter().map(|i| i.to_string()).collect(),
        Err(e) => r.errors.push(format!("A/AAAA: {e}")),
    }
    lookup!(cname, dns.records(host, "CNAME", ID), "CNAME");
    lookup!(ns, dns.records(host, "NS", ID), "NS");
    lookup!(mx, dns.records(host, "MX", ID), "MX");
    lookup!(txt, dns.txt(host, ID), "TXT");
    lookup!(caa, dns.records(host, "CAA", ID), "CAA");
    lookup!(soa, dns.records(host, "SOA", ID), "SOA");
    r.spf = spf_of(&r.txt);
    match dns.txt(&format!("_dmarc.{host}"), ID).await {
        Ok(v) => r.dmarc = dmarc_of(&v),
        Err(e) => r.errors.push(format!("DMARC: {e}")),
    }
    let first = |v: Vec<String>, prefix: &str| v.into_iter().find(|t| t.to_ascii_lowercase().starts_with(prefix)).map(|t| t.chars().take(300).collect());
    match dns.txt(&format!("_mta-sts.{host}"), ID).await {
        Ok(v) => r.mta_sts = first(v, "v=stsv1"),
        Err(e) => r.errors.push(format!("MTA-STS: {e}")),
    }
    match dns.txt(&format!("_smtp._tls.{host}"), ID).await {
        Ok(v) => r.tls_rpt = first(v, "v=tlsrptv1"),
        Err(e) => r.errors.push(format!("TLS-RPT: {e}")),
    }
    match dns.txt(&format!("default._bimi.{host}"), ID).await {
        Ok(v) => r.bimi = first(v, "v=bimi1"),
        Err(e) => r.errors.push(format!("BIMI: {e}")),
    }
    r
}

const MAX_HOPS: usize = 6;

pub async fn http(client: &ScopedClient, entry: &HostEntry) -> HttpRecon {
    fetch_home(client, entry).await.0
}

/// Walk the redirect chain to the home page. Returns the summary, the final response (for the header, page and
/// TLS analyses: they reuse it rather than sending more requests) and the first certificate seen.
pub async fn fetch_home(client: &ScopedClient, entry: &HostEntry) -> (HttpRecon, Option<crate::client::ScopedResponse>, Option<Vec<u8>>) {
    let mut r = HttpRecon::default();
    let mut cert: Option<Vec<u8>> = None;
    let mut url = entry.base_url();
    for _ in 0..MAX_HOPS {
        let resp = match client.send_no_follow(Method::GET, &url, ID, &[], None, None).await {
            Ok(x) => x,
            Err(e) => {
                let msg = e.to_string();
                if let Some(last) = r.chain.last_mut() {
                    last.note = Some(format!("not followed: {msg}"));
                } else {
                    r.errors.push(format!("GET {url}: {msg}"));
                }
                return (r, None, cert);
            }
        };
        if cert.is_none() {
            cert = resp.peer_cert.clone();
        }
        let location = resp.header("location").map(|l| l.chars().take(300).collect::<String>());
        r.chain.push(Hop { url: url.to_string(), status: resp.status, location: location.clone(), note: None });
        if (300..400).contains(&resp.status) {
            let Some(next) = location.as_deref().and_then(|l| url.join(l).ok()) else { return (r, None, cert) };
            url = next;
            continue;
        }
        r.final_url = Some(url.to_string());
        r.status = Some(resp.status);
        r.server = resp.header("server").map(|s| s.chars().take(120).collect());
        r.powered_by = resp.header("x-powered-by").map(|s| s.chars().take(120).collect());
        r.content_type = resp.header("content-type").map(|s| s.chars().take(120).collect());
        let names: Vec<String> = resp.headers.keys().map(|k| k.as_str().to_string()).collect();
        r.security_headers = present_security_headers(&names);
        r.cookies = cookie_names(&resp.header_all("set-cookie"));
        r.cookie_flags = crate::recon_extra::parse_cookies(&resp.header_all("set-cookie"));
        r.edge = crate::recon_extra::detect_edge(&header_pairs(&resp));
        let body = resp.text();
        r.title = page_title(&body);
        let mut tech: Vec<String> = from_headers(r.server.as_deref(), r.powered_by.as_deref()).into_iter().chain(from_html(&body)).map(|c| format!("{} {} ({})", c.name, c.version, c.source)).collect();
        tech.dedup();
        r.technologies = tech;
        return (r, Some(resp), cert);
    }
    if let Some(last) = r.chain.last_mut() {
        last.note = Some(format!("stopped after {MAX_HOPS} hops"));
    }
    (r, None, cert)
}

fn header_pairs(resp: &crate::client::ScopedResponse) -> Vec<(String, String)> {
    resp.headers.iter().filter_map(|(k, v)| Some((k.as_str().to_ascii_lowercase(), v.to_str().ok()?.to_string()))).collect()
}

pub async fn files(client: &ScopedClient, entry: &HostEntry) -> Vec<FileRecon> {
    let mut out = Vec::new();
    for (path, parse) in [
        ("/robots.txt", parse_robots as fn(&str) -> Vec<String>),
        ("/sitemap.xml", parse_sitemap),
        ("/.well-known/security.txt", parse_security_txt),
        ("/humans.txt", parse_humans),
        ("/.well-known/openid-configuration", crate::recon_extra::parse_openid),
    ] {
        let url = entry.base_url().join(path).expect("static path");
        let f = match client.get(&url, ID).await {
            Ok(r) if r.status == 200 => {
                let body = r.text();
                // a soft-404 page is not a robots.txt: skip HTML answers
                let html = body.trim_start().to_ascii_lowercase().starts_with("<!doctype html") || body.trim_start().to_ascii_lowercase().starts_with("<html");
                if html {
                    FileRecon { path: path.into(), found: false, status: Some(200), summary: vec!["answers 200 with an HTML page (not the file)".into()] }
                } else {
                    FileRecon { path: path.into(), found: true, status: Some(200), summary: parse(&body) }
                }
            }
            Ok(r) => FileRecon { path: path.into(), found: false, status: Some(r.status), summary: vec![] },
            Err(e) => FileRecon { path: path.into(), found: false, status: None, summary: vec![format!("error: {e}")] },
        };
        out.push(f);
    }
    out
}

pub async fn methods(client: &ScopedClient, entry: &HostEntry) -> MethodsRecon {
    match client.options(&entry.base_url(), ID).await {
        Ok(r) => match r.header("allow") {
            Some(a) => parse_allow(a),
            None => MethodsRecon::default(),
        },
        Err(e) => MethodsRecon { errors: vec![e.to_string()], ..Default::default() },
    }
}

/// Run the chosen tools against one in-scope host. `dns` is `None` when no resolver is available.
pub async fn run(client: &ScopedClient, dns_client: Option<&ScopedDns>, entry: &HostEntry, tools: &[Tool]) -> ReconReport {
    let want = |t: Tool| tools.contains(&t);
    let mut rep = ReconReport { host: entry.host.clone(), tools: tools.to_vec(), dns: None, http: None, tls: None, headers: None, page: None, files: vec![], methods: None, email: None, api_spec: vec![], takeover: None, js: None, cors: None, favicon: None, stack: None, findings: vec![], script_changes: vec![], stopped: false };
    if want(Tool::Dns) {
        if let Some(d) = dns_client {
            rep.dns = Some(dns(d, entry.hostname()).await);
        }
    }
    // one walk to the home page serves http, tls, headers, page — and is reused by takeover and js.
    let mut home_text: Option<String> = None;
    if (want(Tool::Http) || want(Tool::Tls) || want(Tool::Headers) || want(Tool::Page) || want(Tool::Takeover) || want(Tool::Js) || want(Tool::Favicon) || want(Tool::Stack)) && !client.is_stopped() {
        let (summary, home, cert) = fetch_home(client, entry).await;
        home_text = home.as_ref().map(|r| r.text());
        if want(Tool::Tls) {
            let tls = match (&cert, entry.scheme) {
                (Some(der), _) => crate::recon_extra::parse_cert(der, entry.hostname(), time::OffsetDateTime::now_utc()),
                (None, crate::scope::Scheme::Http) => crate::recon_extra::TlsRecon { errors: vec!["this site is scanned over plain http, so there is no certificate to read".into()], ..Default::default() },
                (None, _) => crate::recon_extra::TlsRecon { errors: vec!["no certificate was received (the site did not answer)".into()], ..Default::default() },
            };
            // Certificate-expiry monitor (in-scope: read from the same connection, no extra request).
            if tls.errors.is_empty() {
                if tls.days_left < 0 {
                    rep.findings.push(crate::model::Finding::new("tls-expiry", "TLS certificate expired", crate::model::Severity::High, crate::model::Tier::Passive, entry.hostname(), "/", crate::model::Evidence::new(format!("TLS handshake with {}", entry.hostname()), format!("the certificate expired {} day(s) ago ({})", -tls.days_left, tls.not_after), None), "Renew and deploy a valid certificate now; browsers are rejecting this site."));
                } else if tls.days_left < 14 {
                    rep.findings.push(crate::model::Finding::new("tls-expiry", "TLS certificate expiring soon", crate::model::Severity::Medium, crate::model::Tier::Passive, entry.hostname(), "/", crate::model::Evidence::new(format!("TLS handshake with {}", entry.hostname()), format!("the certificate expires in {} day(s) ({})", tls.days_left, tls.not_after), None), "Renew the certificate before it expires; automate renewal if you can."));
                }
            }
            rep.tls = Some(tls);
        }
        if let Some(resp) = &home {
            if want(Tool::Stack) {
                let mut sig = crate::stack::Signals::new(header_pairs(resp), cookie_names(&resp.header_all("set-cookie")), &resp.text());
                if let Some(d) = dns_client {
                    let h = entry.hostname();
                    sig.ns = d.records(h, "NS", ID).await.unwrap_or_default();
                    sig.mx = d.records(h, "MX", ID).await.unwrap_or_default();
                    sig.cname = d.records(h, "CNAME", ID).await.unwrap_or_default();
                    sig.txt = d.txt(h, ID).await.unwrap_or_default();
                }
                let (rules, notes) = crate::stack::load_rules(Some(&crate::paths::config_dir()));
                let mut st = crate::stack::detect(&rules, &sig, &entry.host, time::OffsetDateTime::now_utc());
                st.notes = notes;
                if dns_client.is_none() {
                    st.notes.push("DNS signals (email, DNS provider) were skipped: no resolver".into());
                }
                rep.findings.extend(st.findings.iter().cloned());
                rep.stack = Some(st);
            }
            if want(Tool::Headers) {
                rep.headers = Some(crate::recon_extra::analyse_headers(&header_pairs(resp), resp.url.scheme() == "https"));
            }
            if want(Tool::Page) {
                rep.page = Some(crate::recon_extra::analyse_page(&resp.text(), &resp.url));
            }
        }
        if want(Tool::Http) {
            rep.http = Some(summary);
        }
    }
    if want(Tool::Files) && !client.is_stopped() {
        rep.files = files(client, entry).await;
    }
    if want(Tool::Methods) && !client.is_stopped() {
        rep.methods = Some(methods(client, entry).await);
    }
    if want(Tool::Email) && !client.is_stopped() {
        if let Some(d) = dns_client {
            let (r, f) = email_recon(d, entry).await;
            rep.email = Some(r);
            rep.findings.extend(f);
        }
    }
    if want(Tool::ApiSpec) && !client.is_stopped() {
        let (hits, f) = apispec_recon(client, entry).await;
        rep.api_spec = hits;
        rep.findings.extend(f);
    }
    if want(Tool::Takeover) && !client.is_stopped() {
        if let Some(d) = dns_client {
            let (r, f) = takeover_recon(d, client, entry, home_text.as_deref()).await;
            rep.takeover = Some(r);
            rep.findings.extend(f);
        }
    }
    if want(Tool::Js) && !client.is_stopped() {
        let (r, f) = js_recon(client, entry, home_text.as_deref()).await;
        rep.js = Some(r);
        rep.findings.extend(f);
    }
    if want(Tool::Cors) && !client.is_stopped() {
        let (r, f) = crate::recon_intel::cors_recon(client, entry).await;
        rep.cors = Some(r);
        rep.findings.extend(f);
    }
    if want(Tool::Favicon) && !client.is_stopped() {
        rep.favicon = Some(crate::recon_intel::favicon_recon(client, entry, home_text.as_deref()).await);
    }
    rep.stopped = client.is_stopped();
    rep
}

/// Email authentication depth: SPF (host TXT), DMARC (`_dmarc`), and common DKIM selectors.
pub async fn email_recon(dns: &ScopedDns, entry: &HostEntry) -> (crate::recon_deep::EmailRecon, Vec<crate::model::Finding>) {
    let host = entry.hostname();
    let spf = dns.txt(host, ID).await.ok().and_then(|v| spf_of(&v));
    let dmarc = dns.txt(&format!("_dmarc.{host}"), ID).await.ok().and_then(|v| dmarc_of(&v));
    let mut selectors = Vec::new();
    for sel in crate::recon_deep::DKIM_SELECTORS {
        if let Ok(v) = dns.txt(&format!("{sel}._domainkey.{host}"), ID).await {
            if v.iter().any(|t| t.contains("v=DKIM1") || t.contains("p=")) {
                selectors.push(sel.to_string());
            }
        }
    }
    crate::recon_deep::email_report(entry, spf, dmarc, selectors)
}

/// GET a short list of API-description paths and classify what answers.
pub async fn apispec_recon(client: &ScopedClient, entry: &HostEntry) -> (Vec<crate::recon_deep::ApiSpecHit>, Vec<crate::model::Finding>) {
    let mut hits = Vec::new();
    let mut findings = Vec::new();
    for path in crate::recon_deep::API_SPEC_PATHS {
        if client.is_stopped() {
            break;
        }
        let Ok(url) = entry.base_url().join(path) else { continue };
        if let Ok(resp) = client.get(&url, ID).await {
            let body = resp.text();
            if let Some((hit, finding)) = crate::recon_deep::classify_api_hit(path, resp.status, &body) {
                hits.push(hit);
                if let Some(mut f) = finding {
                    f.host = entry.hostname().to_string();
                    findings.push(f);
                }
            }
        }
    }
    (hits, findings)
}

/// Subdomain-takeover check: CNAME chain + the home page's unclaimed-resource fingerprint. Reuses the shared
/// home-page body when recon already fetched it, so no extra request is sent.
pub async fn takeover_recon(dns: &ScopedDns, client: &ScopedClient, entry: &HostEntry, home: Option<&str>) -> (crate::recon_deep::TakeoverResult, Option<crate::model::Finding>) {
    let cname = dns.records(entry.hostname(), "CNAME", ID).await.unwrap_or_default();
    let owned;
    let body = match home {
        Some(b) => b,
        None => {
            owned = client.get(&entry.base_url(), ID).await.map(|r| r.text()).unwrap_or_default();
            &owned
        }
    };
    crate::recon_deep::takeover_check(entry, &cname, body)
}

/// Analyse the home page's inline JavaScript and its same-host external scripts. Reuses the shared home-page
/// body when available; only the external scripts cost extra (bounded) requests.
pub async fn js_recon(client: &ScopedClient, entry: &HostEntry, home: Option<&str>) -> (crate::recon_deep::JsRecon, Vec<crate::model::Finding>) {
    let owned;
    let home = match home {
        Some(b) => b,
        None => {
            owned = client.get(&entry.base_url(), ID).await.map(|r| r.text()).unwrap_or_default();
            &owned
        }
    };
    let mut js = String::new();
    // inline <script> bodies
    for cap in SCRIPT_INLINE.captures_iter(home).take(40) {
        js.push_str(&cap[1]);
        js.push('\n');
    }
    // same-host external scripts (out-of-scope hosts are refused by the client, so only in-scope ones load)
    let mut fetched = 0;
    for cap in SCRIPT_SRC.captures_iter(home).take(30) {
        if client.is_stopped() {
            break;
        }
        let Ok(url) = entry.base_url().join(&cap[1]) else { continue };
        if !entry.matches(&url) {
            continue; // off-host script: listed by `page`, never fetched here
        }
        if let Ok(resp) = client.get(&url, ID).await {
            js.push_str(&resp.text());
            js.push('\n');
            fetched += 1;
        }
    }
    let (mut r, f) = crate::recon_deep::analyse_js(entry, &js);
    r.scripts_analysed = fetched;
    (r, f)
}

/// Plain-text rendering for the CLI. Everything shown here came from the target: terminal control
/// characters are stripped so a hostile site cannot repaint the screen.
pub fn to_text(r: &ReconReport) -> String {
    fn clean(s: &str) -> String {
        s.chars().filter(|c| !c.is_control()).collect()
    }
    let mut o = format!("recon: {}\n", clean(&r.host));
    let list = |o: &mut String, label: &str, v: &[String]| {
        if !v.is_empty() {
            o.push_str(&format!("  {label:<10} {}\n", v.iter().map(|x| clean(x)).collect::<Vec<_>>().join("\n             ")));
        }
    };
    if let Some(d) = &r.dns {
        o.push_str("DNS\n");
        list(&mut o, "addresses", &d.addresses);
        list(&mut o, "cname", &d.cname);
        list(&mut o, "ns", &d.ns);
        list(&mut o, "mx", &d.mx);
        list(&mut o, "caa", &d.caa);
        list(&mut o, "soa", &d.soa);
        o.push_str(&format!("  spf        {}\n  dmarc      {}\n", d.spf.as_deref().map(clean).unwrap_or_else(|| "none".into()), d.dmarc.as_deref().map(clean).unwrap_or_else(|| "none".into())));
        list(&mut o, "errors", &d.errors);
    }
    if let Some(h) = &r.http {
        o.push_str("HTTP\n");
        for hop in &h.chain {
            o.push_str(&format!("  {} {}{}{}\n", hop.status, clean(&hop.url), hop.location.as_ref().map(|l| format!(" -> {}", clean(l))).unwrap_or_default(), hop.note.as_ref().map(|n| format!(" [{}]", clean(n))).unwrap_or_default()));
        }
        for (k, v) in [("title", &h.title), ("server", &h.server), ("powered-by", &h.powered_by), ("type", &h.content_type)] {
            if let Some(v) = v {
                o.push_str(&format!("  {k:<10} {}\n", clean(v)));
            }
        }
        list(&mut o, "tech", &h.technologies);
        list(&mut o, "cookies", &h.cookies);
        list(&mut o, "sec hdrs", &h.security_headers);
        list(&mut o, "errors", &h.errors);
    }
    if let Some(t) = &r.tls {
        o.push_str("TLS\n");
        if t.errors.is_empty() {
            o.push_str(&format!("  subject    {}\n  issuer     {}\n  valid      {} .. {} ({} days left)\n  key        {} · {}\n", clean(&t.subject), clean(&t.issuer), t.not_before, t.not_after, t.days_left, clean(&t.key), clean(&t.signature)));
            list(&mut o, "names", &t.sans);
            list(&mut o, "warnings", &t.warnings);
        } else {
            list(&mut o, "errors", &t.errors);
        }
    }
    if let Some(h) = &r.headers {
        o.push_str(&format!("HEADERS (grade {})\n", h.grade));
        for c in &h.checks {
            o.push_str(&format!("  {:<8} {:<30} {}\n", c.status, c.name, clean(&c.note)));
        }
    }
    if let Some(p) = &r.page {
        o.push_str(&format!("PAGE\n  forms      {}\n  scripts    {} external file(s), {} inline\n  links      {} internal\n", p.forms.len(), p.scripts.len(), p.inline_scripts, p.internal_links));
        for f in &p.forms {
            o.push_str(&format!("    form {} {} ({} inputs{}{})\n", f.method, clean(&f.action), f.inputs, if f.password { ", password" } else { "" }, if f.file_upload { ", file upload" } else { "" }));
        }
        list(&mut o, "3rd-party", &p.external_hosts);
        list(&mut o, "notes", &p.notes);
    }
    for f in &r.files {
        o.push_str(&format!("{} {}{}\n", clean(&f.path), if f.found { "found" } else { "not found" }, f.status.map(|s| format!(" ({s})")).unwrap_or_default()));
        for s in &f.summary {
            o.push_str(&format!("    {}\n", clean(s)));
        }
    }
    if let Some(m) = &r.methods {
        o.push_str(&format!("METHODS\n  allow      {}\n", if m.allow.is_empty() { "(not disclosed)".into() } else { m.allow.join(", ") }));
        if !m.risky.is_empty() {
            o.push_str(&format!("  risky      {} (advertised; not tested)\n", m.risky.join(", ")));
        }
    }
    if let Some(e) = &r.email {
        o.push_str("EMAIL AUTH\n");
        o.push_str(&format!("  spf        {}\n", e.spf.as_deref().map(clean).unwrap_or_else(|| "(none)".into())));
        if e.spf.is_some() {
            o.push_str(&format!("             {} DNS lookup(s){}\n", e.spf_lookups, e.spf_all.as_deref().map(|a| format!(" · {a}")).unwrap_or_default()));
        }
        o.push_str(&format!("  dmarc      {}\n", e.dmarc_policy.as_deref().map(|p| format!("p={p}")).unwrap_or_else(|| "(none)".into())));
        list(&mut o, "dkim", &e.dkim_selectors);
        list(&mut o, "notes", &e.notes);
    }
    if !r.api_spec.is_empty() {
        o.push_str("API SPEC\n");
        for h in &r.api_spec {
            o.push_str(&format!("  {:<3} {:<28} {}\n", h.status, clean(&h.path), clean(&h.kind)));
        }
    }
    if let Some(t) = &r.takeover {
        o.push_str(&format!("TAKEOVER\n  {}\n", clean(&t.note)));
    }
    if let Some(j) = &r.js {
        o.push_str(&format!("JAVASCRIPT ({} script(s) analysed)\n", j.scripts_analysed));
        list(&mut o, "libraries", &j.libraries);
        list(&mut o, "endpoints", &j.endpoints);
        list(&mut o, "secrets", &j.secret_hits);
    }
    if let Some(c) = &r.cors {
        o.push_str("CORS\n");
        for row in &c.rows {
            o.push_str(&format!("  {:<9} {:<5} {:<11} {}{}\n", clean(&row.kind), clean(&row.path), row.verdict, clean(row.acao.as_deref().unwrap_or("-")), if row.credentials { " + credentials" } else { "" }));
        }
        list(&mut o, "errors", &c.errors);
    }
    if let Some(f) = &r.favicon {
        match f.mmh3 {
            Some(h) => o.push_str(&format!("FAVICON\n  hash       {h}  ({})\n  search     {}\n", clean(&f.url), f.shodan_query.as_deref().map(clean).unwrap_or_default())),
            None => o.push_str(&format!("FAVICON\n  {}\n", f.note.as_deref().map(clean).unwrap_or_else(|| "none".into()))),
        }
    }
    if let Some(st) = &r.stack {
        o.push_str(&crate::stack::to_text(st));
    }
    if !r.script_changes.is_empty() {
        o.push_str("SCRIPT WATCH (since last recon)\n");
        for c in &r.script_changes {
            use crate::scriptwatch::ScriptChange::*;
            let line = match c {
                Added { src, third_party, .. } => format!("  + {} {}", if *third_party { "third-party" } else { "same-site" }, clean(src)),
                Removed { src } => format!("  - removed {}", clean(src)),
                IntegrityLost { src } => format!("  ! lost integrity hash {}", clean(src)),
            };
            o.push_str(&line);
            o.push('\n');
        }
    }
    if !r.findings.is_empty() {
        o.push_str(&format!("FINDINGS ({})\n", r.findings.len()));
        for f in &r.findings {
            o.push_str(&format!("  [{}] {} — {}\n", f.severity.label(), clean(&f.location()), clean(&f.title)));
        }
    }
    if r.stopped {
        o.push_str("(stopped early)\n");
    }
    o
}

/// Used by the UI to avoid showing a `Url` type in view models.
pub fn host_url(entry: &HostEntry) -> Url {
    entry.base_url()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn titles_are_collapsed_capped_and_optional() {
        assert_eq!(page_title("<html><TITLE>\n  My   Site \n</title>"), Some("My Site".into()));
        assert_eq!(page_title("<title></title>"), None);
        assert_eq!(page_title("no title"), None);
        assert_eq!(page_title(&format!("<title>{}</title>", "x".repeat(500))).unwrap().len(), 160);
    }

    #[test]
    fn spf_and_dmarc_are_picked_out_of_txt() {
        let txt = vec!["google-site-verification=abc".to_string(), "v=spf1 include:_spf.example.net -all".into(), "V=DMARC1; p=none".into()];
        assert!(spf_of(&txt).unwrap().contains("-all"));
        assert!(dmarc_of(&txt).unwrap().to_lowercase().contains("p=none"));
        assert!(spf_of(&[]).is_none());
    }

    #[test]
    fn only_present_security_headers_are_listed_and_cookie_values_are_dropped() {
        let h = vec!["Strict-Transport-Security".to_string(), "X-Foo".into(), "x-frame-options".into()];
        assert_eq!(present_security_headers(&h), vec!["strict-transport-security", "x-frame-options"]);
        assert_eq!(cookie_names(&["sid=SECRETVALUE; Path=/; HttpOnly", "sid=other", "theme=dark"]), vec!["sid", "theme"]);
    }

    #[test]
    fn robots_lists_disallowed_paths_and_sitemaps_without_fetching_them() {
        let s = parse_robots("User-agent: *\nDisallow: /admin # private\nDisallow:\nDisallow: /tmp\nSitemap: https://x.test/sitemap.xml\n");
        assert_eq!(s[0], "2 disallowed path(s)");
        assert!(s.contains(&"disallow /admin".to_string()) && s.contains(&"sitemap https://x.test/sitemap.xml".to_string()));
    }

    #[test]
    fn sitemaps_and_security_txt() {
        let s = parse_sitemap("<urlset><url><loc>https://a/1</loc></url><url><loc>https://a/2</loc></url></urlset>");
        assert!(s[0].starts_with("urlset with 2"));
        assert!(parse_sitemap("<sitemapindex><sitemap><loc>https://a/s1.xml</loc></sitemap></sitemapindex>")[0].starts_with("sitemap index with 1 <loc> entry"));
        let t = parse_security_txt("# hi\nContact: mailto:sec@x.test\nExpires: 2027-01-01T00:00:00Z\nRandom: no\n");
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn allow_header_flags_state_changing_methods_without_testing_them() {
        let m = parse_allow("GET, HEAD, options, PUT, delete, GET");
        assert_eq!(m.allow, vec!["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]);
        assert_eq!(m.risky, vec!["PUT", "DELETE"]);
    }

    #[test]
    fn report_json_keeps_the_field_names_the_front_end_expects() {
        let r = ReconReport { host: "a".into(), tools: Tool::ALL.to_vec(), dns: Some(DnsRecon::default()), http: Some(HttpRecon::default()), tls: Some(Default::default()), headers: Some(Default::default()), page: Some(Default::default()), files: vec![FileRecon { path: "/x".into(), found: false, status: None, summary: vec![] }], methods: Some(MethodsRecon::default()), email: None, api_spec: vec![], takeover: None, js: None, cors: None, favicon: None, stack: None, findings: vec![], script_changes: vec![], stopped: false };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["tools"], serde_json::json!(["dns", "http", "tls", "headers", "page", "files", "methods", "email", "api_spec", "takeover", "js", "cors", "favicon", "stack"]));
        for k in ["tls", "headers", "page", "api_spec", "findings"] { assert!(v.get(k).is_some(), "{k}"); }
        for k in ["mta_sts", "tls_rpt", "bimi"] { assert!(v["dns"].get(k).is_some(), "dns.{k}"); }
        for k in ["edge", "cookie_flags"] { assert!(v["http"].get(k).is_some(), "http.{k}"); }
        for k in ["addresses", "cname", "ns", "mx", "txt", "caa", "soa", "spf", "dmarc", "errors"] { assert!(v["dns"].get(k).is_some(), "dns.{k}"); }
        for k in ["chain", "final_url", "status", "title", "server", "powered_by", "content_type", "technologies", "cookies", "security_headers", "errors"] { assert!(v["http"].get(k).is_some(), "http.{k}"); }
        for k in ["allow", "risky", "errors"] { assert!(v["methods"].get(k).is_some(), "methods.{k}"); }
        assert!(v["files"][0].get("summary").is_some());
    }

    #[test]
    fn text_output_strips_control_characters_from_target_supplied_text() {
        let r = ReconReport {
            host: "a.test".into(),
            tools: vec![Tool::Http],
            dns: None,
            http: Some(HttpRecon { title: Some("hello\x1b[2J\x1b[31mevil\r".into()), ..Default::default() }),
            tls: None,
            headers: None,
            page: None,
            files: vec![],
            methods: None,
            email: None,
            api_spec: vec![],
            takeover: None,
            js: None,
            cors: None,
            favicon: None,
            stack: None,
            findings: vec![],
            script_changes: vec![],
            stopped: false,
        };
        let t = to_text(&r);
        assert!(!t.contains('\x1b') && !t.contains('\r'), "{t:?}");
    }
}
