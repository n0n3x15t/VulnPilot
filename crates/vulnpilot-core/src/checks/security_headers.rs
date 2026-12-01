//! `security-headers`: GET `/` and flag missing CSP, HSTS, X-Content-Type-Options,
//! X-Frame-Options / frame-ancestors and Referrer-Policy.

use async_trait::async_trait;
use reqwest::header::HeaderMap;

use super::endpoint_of;
use crate::check::{Check, CheckContext};
use crate::model::{Evidence, Finding, Severity, Tier};

pub struct SecurityHeaders;

pub const ID: &str = "security-headers";

#[derive(Debug, PartialEq)]
pub struct Missing {
    pub header: &'static str,
    pub severity: Severity,
    pub fix: &'static str,
}

/// Pure analysis, so it is unit-testable without a network. HSTS only applies over HTTPS.
pub fn analyze(headers: &HeaderMap, https: bool) -> Vec<Missing> {
    let has = |n: &str| headers.get(n).is_some();
    let csp = headers.get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or("");
    let mut out = Vec::new();

    if csp.is_empty() {
        out.push(Missing {
            header: "Content-Security-Policy",
            severity: Severity::Medium,
            fix: "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
        });
    }
    if https && !has("strict-transport-security") {
        out.push(Missing {
            header: "Strict-Transport-Security",
            severity: Severity::Medium,
            fix: "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        });
    }
    if !headers
        .get("x-content-type-options")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("nosniff"))
    {
        out.push(Missing { header: "X-Content-Type-Options", severity: Severity::Low, fix: "X-Content-Type-Options: nosniff" });
    }
    if !has("x-frame-options") && !csp.to_ascii_lowercase().contains("frame-ancestors") {
        out.push(Missing {
            header: "X-Frame-Options / frame-ancestors",
            severity: Severity::Medium,
            fix: "X-Frame-Options: DENY (or CSP frame-ancestors 'none')",
        });
    }
    if !has("referrer-policy") {
        out.push(Missing { header: "Referrer-Policy", severity: Severity::Low, fix: "Referrer-Policy: strict-origin-when-cross-origin" });
    }
    out
}

#[async_trait]
impl Check for SecurityHeaders {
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
        if resp.status >= 500 {
            ctx.warn(ID, format!("GET / returned {}, skipped", resp.status));
            return vec![];
        }
        let https = resp.url.scheme() == "https";
        let missing = analyze(&resp.headers, https);
        if missing.is_empty() {
            return vec![];
        }

        // One finding per host keeps the diff key (check+host+endpoint) stable as headers get fixed.
        let severity = missing.iter().map(|m| m.severity).max().unwrap_or(Severity::Low);
        let names: Vec<&str> = missing.iter().map(|m| m.header).collect();
        let fixes: Vec<&str> = missing.iter().map(|m| m.fix).collect();
        vec![Finding::new(
            ID,
            format!("Missing security headers ({})", missing.len()),
            severity,
            Tier::Passive,
            ctx.host_name(),
            endpoint_of(&url),
            Evidence::new(
                format!("GET {url}"),
                format!("HTTP {}; missing: {}", resp.status, names.join(", ")),
                None,
            ),
            format!("Add these response headers at the web server or CDN:\n{}", fixes.join("\n")),
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderName, HeaderValue};

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn names(m: &[Missing]) -> Vec<&str> {
        m.iter().map(|m| m.header).collect()
    }

    #[test]
    fn empty_response_flags_everything_over_https() {
        let m = analyze(&HeaderMap::new(), true);
        assert_eq!(
            names(&m),
            vec![
                "Content-Security-Policy",
                "Strict-Transport-Security",
                "X-Content-Type-Options",
                "X-Frame-Options / frame-ancestors",
                "Referrer-Policy"
            ]
        );
    }

    #[test]
    fn hsts_is_not_demanded_over_plain_http() {
        let m = analyze(&HeaderMap::new(), false);
        assert!(!names(&m).contains(&"Strict-Transport-Security"));
    }

    #[test]
    fn fully_hardened_response_is_clean() {
        let h = hm(&[
            ("content-security-policy", "default-src 'self'"),
            ("strict-transport-security", "max-age=31536000"),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
        ]);
        assert!(analyze(&h, true).is_empty());
    }

    #[test]
    fn frame_ancestors_in_csp_satisfies_clickjacking_protection() {
        let h = hm(&[("content-security-policy", "default-src 'self'; frame-ancestors 'none'")]);
        assert!(!names(&analyze(&h, true)).contains(&"X-Frame-Options / frame-ancestors"));
    }

    #[test]
    fn wrong_nosniff_value_is_still_missing() {
        let h = hm(&[("x-content-type-options", "sniff")]);
        assert!(names(&analyze(&h, true)).contains(&"X-Content-Type-Options"));
    }
}
