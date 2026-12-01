//! `software-fingerprint`: identify server / CMS / plugin versions from the `Server` header,
//! `X-Powered-By`, the `generator` meta tag, WordPress `/feed/` and `readme.html`, and plugin asset
//! URLs. Each component is mapped to CVEs from the LOCAL threat data file; a component with no
//! record is reported at Info, and absence of a record is never claimed to mean "not vulnerable".

use std::collections::BTreeSet;
use std::sync::LazyLock;

use async_trait::async_trait;
use regex::Regex;

use crate::check::{Check, CheckContext};
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::threat::ThreatData;

pub struct SoftwareFingerprint;

pub const ID: &str = "software-fingerprint";

static SERVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(apache|nginx|microsoft-iis|litespeed|openresty|lighttpd)/([0-9][0-9A-Za-z.\-]*)").unwrap()
});
static POWERED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(php)/([0-9][0-9A-Za-z.\-]*)").unwrap());
static GENERATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<meta[^>]+name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']"#).unwrap()
});
static GENERATOR_REV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<meta[^>]+content\s*=\s*["']([^"']+)["'][^>]*name\s*=\s*["']generator["']"#).unwrap()
});
static WP_FEED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"wordpress\.org/\?v=([0-9][0-9.]*)").unwrap());
static WP_README: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bversion\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)").unwrap());
static WP_PLUGIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/wp-content/plugins/([a-zA-Z0-9_\-]+)/[^\s\x22'<>]*?\?(?:[^\s\x22'<>]*&(?:amp;)?)?ver=([0-9][0-9.]*)").unwrap());
static GEN_VERSIONED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(wordpress|drupal|joomla)[!\s]*([0-9]+(?:\.[0-9]+)*)").unwrap());

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Component {
    /// Normalized key used to look up CVE records.
    pub product: String,
    /// Display name.
    pub name: String,
    pub version: String,
    /// Where we saw it.
    pub source: String,
}

fn normalize_server(name: &str) -> (&'static str, &'static str) {
    match name.to_ascii_lowercase().as_str() {
        "apache" => ("apache-httpd", "Apache httpd"),
        "nginx" => ("nginx", "nginx"),
        "microsoft-iis" => ("microsoft-iis", "Microsoft IIS"),
        "litespeed" => ("litespeed", "LiteSpeed"),
        "openresty" => ("openresty", "OpenResty"),
        _ => ("lighttpd", "lighttpd"),
    }
}

/// Extract components from response headers (pure).
pub fn from_headers(server: Option<&str>, powered_by: Option<&str>) -> Vec<Component> {
    let mut out = Vec::new();
    if let Some(c) = server.and_then(|s| SERVER.captures(s)) {
        let (product, name) = normalize_server(&c[1]);
        out.push(Component { product: product.into(), name: name.into(), version: c[2].to_string(), source: "Server header".into() });
    }
    if let Some(c) = powered_by.and_then(|s| POWERED.captures(s)) {
        out.push(Component { product: "php".into(), name: "PHP".into(), version: c[2].to_string(), source: "X-Powered-By header".into() });
    }
    out
}

/// Extract components from a homepage body (pure): generator meta + WordPress plugin asset versions.
pub fn from_html(html: &str) -> Vec<Component> {
    let mut out = Vec::new();
    let generator = GENERATOR.captures(html).or_else(|| GENERATOR_REV.captures(html)).map(|c| c[1].to_string());
    if let Some(g) = generator {
        if let Some(c) = GEN_VERSIONED.captures(&g) {
            let name = match c[1].to_ascii_lowercase().as_str() {
                "wordpress" => "WordPress",
                "drupal" => "Drupal",
                _ => "Joomla",
            };
            out.push(Component { product: name.to_ascii_lowercase(), name: name.into(), version: c[2].to_string(), source: "generator meta tag".into() });
        }
    }
    let mut seen = BTreeSet::new();
    for c in WP_PLUGIN.captures_iter(html) {
        if seen.insert((c[1].to_string(), c[2].to_string())) {
            out.push(Component {
                product: format!("wp-plugin:{}", c[1].to_ascii_lowercase()),
                name: format!("WordPress plugin {}", &c[1]),
                version: c[2].to_string(),
                source: "plugin asset URL (?ver= may be the asset version, not the plugin version)".into(),
            });
        }
    }
    out
}

pub fn wp_from_feed(body: &str) -> Option<Component> {
    WP_FEED.captures(body).map(|c| Component { product: "wordpress".into(), name: "WordPress".into(), version: c[1].to_string(), source: "/feed/ generator".into() })
}

pub fn wp_from_readme(body: &str) -> Option<Component> {
    if !body.to_ascii_lowercase().contains("wordpress") {
        return None;
    }
    WP_README.captures(body).map(|c| Component { product: "wordpress".into(), name: "WordPress".into(), version: c[1].to_string(), source: "/readme.html".into() })
}

fn dedupe(mut v: Vec<Component>) -> Vec<Component> {
    // The same product+version seen in several places is one component; keep the first source.
    let mut seen = BTreeSet::new();
    v.retain(|c| seen.insert((c.product.clone(), c.version.clone())));
    v
}

/// Findings for one component against the threat data (pure; no network).
pub fn findings_for(c: &Component, threat: &ThreatData, host: &str, endpoint: &str, request: &str) -> Vec<Finding> {
    let matches = threat.matching(&c.product, &c.version);
    if matches.is_empty() {
        return vec![Finding::new(
            ID,
            format!("{} {} version is disclosed", c.name, c.version),
            Severity::Info,
            Tier::Passive,
            host,
            format!("{endpoint} [{} {}]", c.product, c.version),
            Evidence::new(
                request,
                format!(
                    "{} {} identified from the {}. No matching advisory in the local data file ({} records); that is not proof it is safe. Cross-check with the dependency audit and Nuclei.",
                    c.name, c.version, c.source, threat.cves.len()
                ),
                None,
            ),
            format!("Keep {} patched to the latest supported release and stop advertising the exact version (e.g. Apache `ServerTokens Prod`, nginx `server_tokens off`, PHP `expose_php = Off`).", c.name),
        )];
    }
    matches
        .into_iter()
        .map(|r| {
            let fix = match &r.fixed {
                Some(v) => format!("Upgrade {} to {} or later (first fixed version for {}).", c.name, v, r.id),
                None => format!("Apply the vendor patch for {}.", r.id),
            };
            let mut f = Finding::new(
                ID,
                format!("{} {} is affected by {}", c.name, c.version, r.id),
                r.severity,
                Tier::Passive,
                host,
                format!("{endpoint} [{}]", r.id),
                Evidence::new(request, format!("{} {} identified from the {}. {}", c.name, c.version, c.source, r.summary), None),
                format!("{fix} Also hide the exact version string."),
            );
            f.cve = Some(r.id.clone());
            f
        })
        .collect()
}

#[async_trait]
impl Check for SoftwareFingerprint {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Passive
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let home = ctx.url("/");
        let resp = match ctx.client.get(&home, ID).await {
            Ok(r) => r,
            Err(e) => {
                ctx.warn(ID, format!("GET / failed: {e}"));
                return vec![];
            }
        };
        let mut comps = from_headers(resp.header("server"), resp.header("x-powered-by"));
        let html = resp.text();
        comps.extend(from_html(&html));

        // WordPress version sources. Cheap, read-only GETs.
        for (path, parse) in [("/feed/", wp_from_feed as fn(&str) -> Option<Component>), ("/readme.html", wp_from_readme)] {
            if let Ok(r) = ctx.client.get(&ctx.url(path), ID).await {
                if r.status == 200 {
                    if let Some(c) = parse(&r.text()) {
                        comps.push(c);
                    }
                }
            }
        }

        let mut findings = Vec::new();
        if comps.iter().any(|c| c.product == "wordpress" || c.product.starts_with("wp-plugin:")) {
            ctx.signal("wordpress");
        }
        for c in dedupe(comps) {
            findings.extend(findings_for(&c, &ctx.threat, ctx.host_name(), "/", &format!("GET {home}")));
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_server_and_php_headers() {
        let c = from_headers(Some("Apache/2.4.49 (Unix) OpenSSL/1.1.1"), Some("PHP/7.4.3"));
        assert_eq!(c.len(), 2);
        assert_eq!((c[0].product.as_str(), c[0].version.as_str()), ("apache-httpd", "2.4.49"));
        assert_eq!((c[1].product.as_str(), c[1].version.as_str()), ("php", "7.4.3"));
        assert!(from_headers(Some("nginx"), None).is_empty(), "no version, no component");
        assert_eq!(from_headers(Some("nginx/1.18.0 (Ubuntu)"), None)[0].product, "nginx");
    }

    #[test]
    fn parses_generator_in_either_attribute_order() {
        let a = from_html(r#"<meta name="generator" content="WordPress 6.1.1" />"#);
        assert_eq!((a[0].product.as_str(), a[0].version.as_str()), ("wordpress", "6.1.1"));
        let b = from_html(r#"<meta content="Drupal 9 (https://www.drupal.org)" name="generator">"#);
        assert_eq!(b[0].product, "drupal");
        assert!(from_html(r#"<meta name="generator" content="Hugo">"#).is_empty());
    }

    #[test]
    fn parses_plugin_versions_from_asset_urls() {
        let html = r#"<link href="/wp-content/plugins/akismet/css/a.css?ver=4.0.1"><script src="/wp-content/plugins/akismet/js/a.js?ver=4.0.1"></script>
                      <script src="/wp-content/plugins/contact-form-7/x.js?foo=1&amp;ver=5.2"></script>"#;
        let c = from_html(html);
        assert_eq!(c.len(), 2, "same plugin+version dedupes: {c:?}");
        assert_eq!(c[0].product, "wp-plugin:akismet");
        assert_eq!(c[1].product, "wp-plugin:contact-form-7");
        assert_eq!(c[1].version, "5.2");
    }

    #[test]
    fn wordpress_feed_and_readme() {
        assert_eq!(wp_from_feed("<generator>https://wordpress.org/?v=6.1</generator>").unwrap().version, "6.1");
        assert_eq!(wp_from_readme("<h1>WordPress</h1> Version 6.0.3").unwrap().version, "6.0.3");
        assert!(wp_from_readme("Version 2.0 of my app").is_none());
    }

    #[test]
    fn cve_matches_become_findings_with_cve_and_fix_version() {
        let t = ThreatData::seed();
        let c = Component { product: "apache-httpd".into(), name: "Apache httpd".into(), version: "2.4.49".into(), source: "Server header".into() };
        let f = findings_for(&c, &t, "h", "/", "GET http://h/");
        let ids: Vec<&str> = f.iter().map(|f| f.cve.as_deref().unwrap()).collect();
        assert_eq!(ids, vec!["CVE-2021-41773", "CVE-2021-42013"]);
        assert!(f.iter().any(|f| f.severity == Severity::Critical));
        let fix = f.iter().find(|f| f.cve.as_deref() == Some("CVE-2021-42013")).unwrap();
        assert!(fix.remediation.contains("2.4.51"));
        // distinct endpoints so the diff key (check+host+endpoint) never collides
        assert_ne!(f[0].endpoint, f[1].endpoint);
    }

    #[test]
    fn unmatched_component_is_info_and_does_not_claim_safety() {
        let t = ThreatData::seed();
        let c = Component { product: "apache-httpd".into(), name: "Apache httpd".into(), version: "2.4.58".into(), source: "Server header".into() };
        let f = findings_for(&c, &t, "h", "/", "GET http://h/");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Info);
        assert!(f[0].evidence.note.contains("not proof it is safe"));
        assert!(f[0].cve.is_none());
    }

    #[test]
    fn dedupe_keeps_one_per_product_version() {
        let a = Component { product: "wordpress".into(), name: "WordPress".into(), version: "6.1".into(), source: "a".into() };
        let b = Component { source: "b".into(), ..a.clone() };
        assert_eq!(dedupe(vec![a, b]).len(), 1);
    }
}
