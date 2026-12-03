//! Deeper read-only recon, all in-scope and non-destructive: email authentication depth, API-spec discovery,
//! subdomain-takeover fingerprinting, and JavaScript analysis. The network parts (DNS, GETs of the host's own
//! paths and scripts) live in [`crate::recon::run`]; everything here is pure analysis so it is unit-tested.
//!
//! Scope note: these tools only ever read the in-scope host's own DNS, pages and scripts. Third-party scripts
//! are *listed*, never fetched (that would leave scope). Domain-registration expiry (RDAP) is intentionally
//! not here: it would contact an out-of-scope registry server.

use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::model::{Evidence, Finding, Severity, Tier};
use crate::scope::HostEntry;

// ---- email authentication depth ----------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct EmailRecon {
    pub spf: Option<String>,
    /// DNS-lookup-causing mechanisms in the SPF record (the RFC 7208 limit is 10).
    pub spf_lookups: usize,
    pub spf_all: Option<String>,
    pub dmarc: Option<String>,
    pub dmarc_policy: Option<String>,
    pub dmarc_pct: Option<u8>,
    /// DKIM selectors that resolved (common names probed under `_domainkey`).
    pub dkim_selectors: Vec<String>,
    pub notes: Vec<String>,
}

/// Mechanisms that each cost one DNS lookup toward the SPF limit of 10 (RFC 7208 §4.6.4).
pub fn spf_lookup_count(spf: &str) -> usize {
    spf.split_whitespace()
        .filter(|tok| {
            let t = tok.trim_start_matches(['+', '-', '~', '?']).to_ascii_lowercase();
            t.starts_with("include:") || t.starts_with("a:") || t == "a" || t.starts_with("mx:") || t == "mx" || t.starts_with("ptr") || t.starts_with("exists:") || t.starts_with("redirect=")
        })
        .count()
}

pub fn spf_all_mode(spf: &str) -> Option<String> {
    spf.split_whitespace()
        .find_map(|t| match t.to_ascii_lowercase().as_str() {
            "-all" => Some("-all (hard fail)".to_string()),
            "~all" => Some("~all (soft fail)".to_string()),
            "?all" => Some("?all (neutral — no protection)".to_string()),
            "+all" => Some("+all (passes everyone — dangerous)".to_string()),
            _ => None,
        })
}

pub fn dmarc_fields(dmarc: &str) -> (Option<String>, Option<u8>) {
    let mut policy = None;
    let mut pct = None;
    for part in dmarc.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("p=") {
            policy = Some(v.trim().to_string());
        } else if let Some(v) = part.strip_prefix("pct=") {
            pct = v.trim().parse().ok();
        }
    }
    (policy, pct)
}

/// Build the email report and any findings from already-fetched DNS values.
pub fn email_report(e: &HostEntry, spf: Option<String>, dmarc: Option<String>, dkim_selectors: Vec<String>) -> (EmailRecon, Vec<Finding>) {
    let mut r = EmailRecon::default();
    let mut findings = Vec::new();
    let fin = |title: &str, sev, note: String, fix: &str| Finding::new("email-auth", title, sev, Tier::Passive, e.hostname(), "/", Evidence::new(format!("{} DNS", e.hostname()), note, None), fix);

    if let Some(spf) = &spf {
        r.spf_lookups = spf_lookup_count(spf);
        r.spf_all = spf_all_mode(spf);
        if r.spf_lookups > 10 {
            findings.push(fin("SPF exceeds the 10-lookup limit", Severity::Medium, format!("the SPF record needs {} DNS lookups; over 10 makes it PermError and SPF is ignored by receivers", r.spf_lookups), "Flatten includes or remove unused ones to get under 10 lookups."));
        }
        if matches!(r.spf_all.as_deref(), Some(s) if s.starts_with("+all") || s.starts_with("?all")) {
            findings.push(fin("SPF offers no protection", Severity::Medium, format!("SPF ends in {}", r.spf_all.clone().unwrap_or_default()), "End SPF in ~all or -all so unlisted senders are rejected."));
        }
    } else {
        findings.push(fin("No SPF record", Severity::Low, "no v=spf1 TXT record: anyone can spoof mail from this domain".into(), "Publish an SPF record listing your legitimate senders, ending in -all."));
    }
    r.spf = spf;

    if let Some(dmarc) = &dmarc {
        let (policy, pct) = dmarc_fields(dmarc);
        if policy.as_deref() == Some("none") {
            findings.push(fin("DMARC policy is p=none", Severity::Low, "DMARC is monitor-only (p=none): spoofed mail is not rejected".into(), "Move to p=quarantine, then p=reject, once your reports look clean."));
        }
        if let Some(p) = pct {
            if p < 100 {
                r.notes.push(format!("DMARC applies to only {p}% of mail (pct={p})"));
            }
        }
        r.dmarc_policy = policy;
        r.dmarc_pct = pct;
    } else {
        findings.push(fin("No DMARC record", Severity::Low, "no _dmarc TXT record: receivers get no instruction on spoofed mail".into(), "Publish a DMARC record, starting at p=none to gather reports."));
    }
    r.dmarc = dmarc;
    r.dkim_selectors = dkim_selectors;
    (r, findings)
}

/// Common DKIM selectors worth probing under `<selector>._domainkey.<host>`.
pub const DKIM_SELECTORS: &[&str] = &["default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2", "mandrill", "mailchimp", "sendgrid", "amazonses", "zoho", "fm1", "fm2", "fm3", "protonmail", "pm"];

// ---- API-spec discovery ------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ApiSpecHit {
    pub path: String,
    pub status: u16,
    pub kind: String,
}

/// Paths probed for an exposed API description. All are GETs of the host's own paths.
pub const API_SPEC_PATHS: &[&str] = &[
    "/openapi.json", "/openapi.yaml", "/swagger.json", "/swagger.yaml", "/swagger/v1/swagger.json", "/v2/api-docs",
    "/v3/api-docs", "/api-docs", "/swagger-ui.html", "/swagger-ui/", "/api/swagger.json", "/.well-known/openapi.json",
    "/graphql", "/api/graphql", "/graphiql", "/redoc", "/api/schema", "/api/schema/",
];

/// Classify a probed API path from its status and a short body sample.
pub fn classify_api_hit(path: &str, status: u16, body: &str) -> Option<(ApiSpecHit, Option<Finding>)> {
    if !(status == 200 || status == 400 || status == 405) {
        return None;
    }
    let low = body.to_ascii_lowercase();
    let is_graphql = path.contains("graphql") || path.contains("graphiql");
    let (kind, sev, title, note) = if is_graphql {
        let introspects = low.contains("__schema") || low.contains("\"types\"") || low.contains("querytype");
        if introspects {
            ("graphql (introspection enabled)".to_string(), Some(Severity::Medium), "GraphQL introspection enabled", "the GraphQL endpoint answers introspection queries, exposing the full schema")
        } else if status == 200 || status == 400 {
            ("graphql endpoint".to_string(), Some(Severity::Info), "GraphQL endpoint exposed", "a GraphQL endpoint is reachable")
        } else {
            return None;
        }
    } else if status == 200 && (low.contains("openapi") || low.contains("swagger") || low.contains("\"paths\"")) {
        ("openapi/swagger document".to_string(), Some(Severity::Low), "API specification exposed", "the full API specification is publicly readable, mapping every endpoint and parameter")
    } else if status == 200 && (low.contains("<html") && (path.contains("swagger") || path.contains("redoc") || path.contains("graphiql"))) {
        ("api docs UI".to_string(), Some(Severity::Info), "API docs UI exposed", "an interactive API documentation page is public")
    } else {
        return None;
    };
    let hit = ApiSpecHit { path: path.to_string(), status, kind };
    let finding = sev.map(|s| Finding::new("api-spec", title, s, Tier::Passive, "", path, Evidence::new(format!("GET {path}"), note, Some(body)), "Confirm this should be public; require authentication or remove it from production if not."));
    Some((hit, finding))
}

// ---- subdomain-takeover fingerprinting ---------------------------------------------------------------------

/// (provider, CNAME substring that points at it, fingerprint seen in the body when the resource is unclaimed).
pub const TAKEOVER_FINGERPRINTS: &[(&str, &str, &str)] = &[
    ("AWS S3", "s3.amazonaws.com", "NoSuchBucket"),
    ("AWS S3", "s3-website", "NoSuchBucket"),
    ("GitHub Pages", "github.io", "There isn't a GitHub Pages site here"),
    ("Heroku", "herokudns.com", "No such app"),
    ("Heroku", "herokuapp.com", "No such app"),
    ("Azure", "azurewebsites.net", "Error 404 - Web app not found"),
    ("Azure Traffic Manager", "trafficmanager.net", "Error 404"),
    ("Fastly", "fastly.net", "Fastly error: unknown domain"),
    ("Shopify", "myshopify.com", "Sorry, this shop is currently unavailable"),
    ("Surge.sh", "surge.sh", "project not found"),
    ("Bitbucket", "bitbucket.io", "Repository not found"),
    ("Ghost", "ghost.io", "Domain error"),
    ("Pantheon", "pantheonsite.io", "The gods are wise"),
    ("Tumblr", "domains.tumblr.com", "Whatever you were looking for doesn't currently exist at this address"),
    ("Zendesk", "zendesk.com", "Help Center Closed"),
    ("Readthedocs", "readthedocs.io", "unknown to Read the Docs"),
    ("Cargo", "cargocollective.com", "404 Not Found"),
    ("Unbounce", "unbouncepages.com", "The requested URL was not found on this server"),
];

#[derive(Debug, Clone, Serialize)]
pub struct TakeoverResult {
    pub cname: Vec<String>,
    pub provider: Option<String>,
    pub vulnerable: bool,
    pub note: String,
}

/// Given the host's CNAME chain and the home page body, decide whether it looks like a dangling takeover.
pub fn takeover_check(e: &HostEntry, cname: &[String], body: &str) -> (TakeoverResult, Option<Finding>) {
    for (provider, needle, fingerprint) in TAKEOVER_FINGERPRINTS {
        let points_here = cname.iter().any(|c| c.to_ascii_lowercase().contains(needle));
        if points_here {
            let dangling = body.contains(fingerprint);
            let note = if dangling {
                format!("CNAME points at {provider} and the page shows its unclaimed-resource message (\"{fingerprint}\")")
            } else {
                format!("CNAME points at {provider} (claimed — serving content)")
            };
            let finding = dangling.then(|| {
                Finding::new("subdomain-takeover", format!("Possible subdomain takeover ({provider})"), Severity::High, Tier::Passive, e.hostname(), "/", Evidence::new(format!("GET https://{}", e.hostname()), note.clone(), Some(fingerprint)), "Remove the dangling DNS record, or re-claim the resource at the provider before someone else does.")
            });
            return (TakeoverResult { cname: cname.to_vec(), provider: Some(provider.to_string()), vulnerable: dangling, note }, finding);
        }
    }
    (TakeoverResult { cname: cname.to_vec(), provider: None, vulnerable: false, note: "no CNAME to a known takeover-prone provider".into() }, None)
}

// ---- JavaScript analysis -----------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct JsRecon {
    pub scripts_analysed: usize,
    pub libraries: Vec<String>,
    pub endpoints: Vec<String>,
    /// Secret-looking strings (the *kind*; the value is redacted in evidence, never stored raw).
    pub secret_hits: Vec<String>,
}

static LIB_VERSION: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        ("jQuery", Regex::new(r"(?i)jquery[.-]?v?(\d+\.\d+(?:\.\d+)?)").unwrap()),
        ("AngularJS", Regex::new(r#"(?i)angular(?:js)?["/ -]v?(\d+\.\d+\.\d+)"#).unwrap()),
        ("Lodash", Regex::new(r"(?i)lodash[.-@]?v?(\d+\.\d+\.\d+)").unwrap()),
        ("Bootstrap", Regex::new(r"(?i)bootstrap[.-]?v?(\d+\.\d+\.\d+)").unwrap()),
        ("Vue", Regex::new(r"(?i)vue[.-@]?v?(\d+\.\d+\.\d+)").unwrap()),
        ("React", Regex::new(r#"(?i)react(?:-dom)?[@/ ]v?(\d+\.\d+\.\d+)"#).unwrap()),
        ("Moment.js", Regex::new(r"(?i)moment[.-@]?v?(\d+\.\d+\.\d+)").unwrap()),
    ]
});

/// Secret patterns. The capture is the token; it is reported by *name* and the raw value is redacted.
static SECRET_PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        ("AWS access key id", Regex::new(r"AKIA[0-9A-Z]{16}").unwrap()),
        ("Google API key", Regex::new(r"AIza[0-9A-Za-z_\-]{35}").unwrap()),
        ("Slack token", Regex::new(r"xox[baprs]-[0-9A-Za-z-]{10,}").unwrap()),
        ("Stripe live key", Regex::new(r"sk_live_[0-9A-Za-z]{20,}").unwrap()),
        ("GitHub token", Regex::new(r"gh[pousr]_[0-9A-Za-z]{30,}").unwrap()),
        ("JWT", Regex::new(r"eyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}").unwrap()),
        ("private key block", Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----").unwrap()),
    ]
});

static ENDPOINT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"["'`](/(?:api|v\d|graphql|rest|internal|admin|auth|oauth|user|account|data)[A-Za-z0-9_/\-.]*)["'`]"#).unwrap());

/// Analyse concatenated in-scope JavaScript. Pure; produces the report plus findings.
pub fn analyse_js(e: &HostEntry, host_js: &str) -> (JsRecon, Vec<Finding>) {
    let mut r = JsRecon::default();
    let mut findings = Vec::new();

    let mut libs = std::collections::BTreeSet::new();
    for (name, re) in LIB_VERSION.iter() {
        if let Some(c) = re.captures(host_js) {
            libs.insert(format!("{name} {}", &c[1]));
        }
    }
    r.libraries = libs.into_iter().collect();

    let mut eps = std::collections::BTreeSet::new();
    for c in ENDPOINT.captures_iter(host_js).take(200) {
        eps.insert(c[1].to_string());
    }
    r.endpoints = eps.into_iter().take(100).collect();

    let mut kinds = std::collections::BTreeSet::new();
    for (name, re) in SECRET_PATTERNS.iter() {
        if let Some(m) = re.find(host_js) {
            kinds.insert(*name);
            findings.push(Finding::new(
                "js-secret",
                format!("Secret in JavaScript: {name}"),
                Severity::High,
                Tier::Passive,
                e.hostname(),
                "/",
                Evidence::new("GET (in-scope script)", format!("a {name} appears in client-side JavaScript served by this site"), Some(m.as_str())),
                "Remove the secret from client-side code and rotate it; move it server-side.",
            ));
        }
    }
    r.secret_hits = kinds.into_iter().map(str::to_string).collect();
    (r, findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> HostEntry {
        crate::scope::Scope::from_yaml_str("rate_limit_per_sec: 1\nrequire_ownership_proof: false\nhosts:\n  - host: app.example.com\n    scheme: https\n")
            .unwrap()
            .find_host("app.example.com")
            .unwrap()
            .clone()
    }

    #[test]
    fn spf_lookups_counted() {
        assert_eq!(spf_lookup_count("v=spf1 include:a.com include:b.com mx a:c.com ~all"), 4);
        assert_eq!(spf_all_mode("v=spf1 -all").as_deref(), Some("-all (hard fail)"));
    }

    #[test]
    fn email_flags_p_none_and_missing() {
        let (_r, f) = email_report(&host(), Some("v=spf1 -all".into()), Some("v=DMARC1; p=none".into()), vec![]);
        assert!(f.iter().any(|x| x.title.contains("p=none")));
        let (_r2, f2) = email_report(&host(), None, None, vec![]);
        assert!(f2.iter().any(|x| x.title == "No SPF record") && f2.iter().any(|x| x.title == "No DMARC record"));
    }

    #[test]
    fn graphql_introspection_is_medium() {
        let (_h, f) = classify_api_hit("/graphql", 200, r#"{"data":{"__schema":{"types":[]}}}"#).unwrap();
        let f = f.unwrap();
        assert_eq!(f.severity, Severity::Medium);
        let (_h2, f2) = classify_api_hit("/openapi.json", 200, r#"{"openapi":"3.0.0","paths":{}}"#).unwrap();
        assert_eq!(f2.unwrap().severity, Severity::Low);
        assert!(classify_api_hit("/missing", 404, "nope").is_none());
    }

    #[test]
    fn takeover_only_fires_when_dangling() {
        let (_r, f) = takeover_check(&host(), &["x.s3.amazonaws.com".into()], "<html>NoSuchBucket</html>");
        assert!(f.is_some() && f.unwrap().severity == Severity::High);
        let (_r2, f2) = takeover_check(&host(), &["x.s3.amazonaws.com".into()], "<html>welcome</html>");
        assert!(f2.is_none(), "claimed bucket is not a takeover");
        let (_r3, f3) = takeover_check(&host(), &["cdn.cloudflare.net".into()], "whatever");
        assert!(f3.is_none(), "unknown provider");
    }

    #[test]
    fn js_finds_lib_version_endpoint_and_redacts_secret() {
        let js = r#"var u="/api/v1/users"; /* jquery-3.4.1.min.js */ var k="AKIAIOSFODNN7EXAMPLE";"#;
        let (r, f) = analyse_js(&host(), js);
        assert!(r.libraries.iter().any(|l| l.starts_with("jQuery 3.4.1")));
        assert!(r.endpoints.iter().any(|e| e == "/api/v1/users"));
        assert_eq!(f.len(), 1);
        assert!(f[0].title.contains("AWS access key id"));
        // the raw key must be redacted in the stored snippet
        assert!(!f[0].evidence.snippet.as_deref().unwrap_or("").contains("AKIAIOSFODNN7EXAMPLE"));
    }
}
