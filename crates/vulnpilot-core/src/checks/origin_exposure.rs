//! `origin-exposure`: if this host is fronted by a CDN, look for another IN-SCOPE host that answers
//! directly (no CDN headers) with the same site. That host is probably the origin server, reachable
//! without going through the CDN's WAF/caching. Flag Medium.
//!
//! Limits, on purpose: only hosts listed in scope.yaml are probed (put suspected origin hostnames in
//! scope to have them checked), and "behind a CDN" is judged from response headers, which is a heuristic.

use std::net::IpAddr;
use std::sync::LazyLock;

use async_trait::async_trait;
use regex::Regex;

use crate::check::{Check, CheckContext};
use crate::model::{Evidence, Finding, Severity, Tier};

pub struct OriginExposure;

pub const ID: &str = "origin-exposure";

static TITLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());

/// Which CDN (if any) the response headers reveal.
pub fn cdn_signal(headers: &reqwest::header::HeaderMap) -> Option<&'static str> {
    let has = |n: &str| headers.contains_key(n);
    let val = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    if has("cf-ray") || val("server").contains("cloudflare") {
        Some("Cloudflare")
    } else if has("x-amz-cf-id") || val("via").contains("cloudfront") || val("x-cache").contains("cloudfront") {
        Some("CloudFront")
    } else if has("x-akamai-transformed") || has("akamai-grn") || val("server").contains("akamai") {
        Some("Akamai")
    } else if has("x-fastly-request-id") || val("x-served-by").contains("cache-") {
        Some("Fastly")
    } else if has("x-sucuri-id") {
        Some("Sucuri")
    } else if has("x-cdn") {
        Some("CDN")
    } else {
        None
    }
}

pub fn title_of(html: &str) -> Option<String> {
    TITLE.captures(html).map(|c| c[1].split_whitespace().collect::<Vec<_>>().join(" ")).filter(|t| !t.is_empty())
}

#[async_trait]
impl Check for OriginExposure {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Passive
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let home = ctx.url("/");
        let me = match ctx.client.get(&home, ID).await {
            Ok(r) => r,
            Err(e) => {
                ctx.warn(ID, format!("GET / failed: {e}"));
                return vec![];
            }
        };
        let Some(cdn) = cdn_signal(&me.headers) else { return vec![] };
        let Some(my_title) = title_of(&me.text()) else { return vec![] };

        let my_ips: Vec<IpAddr> = match &ctx.dns {
            Some(d) => d.ips(ctx.host.hostname(), ID).await.unwrap_or_default(),
            None => vec![],
        };

        let mut findings = Vec::new();
        for cand in &ctx.client.scope().hosts {
            if cand.hostname() == ctx.host.hostname() && cand.port() == ctx.host.port() {
                continue;
            }
            let url = cand.base_url();
            let Ok(r) = ctx.client.get(&url, ID).await else { continue };
            if r.status >= 400 || cdn_signal(&r.headers).is_some() {
                continue;
            }
            if title_of(&r.text()).as_deref() != Some(my_title.as_str()) {
                continue;
            }
            // Same A records as the CDN-fronted name means it IS the CDN edge, not a direct origin.
            let cand_ips: Vec<IpAddr> = match &ctx.dns {
                Some(d) => d.ips(cand.hostname(), ID).await.unwrap_or_default(),
                None => vec![],
            };
            if !cand_ips.is_empty() && !my_ips.is_empty() && cand_ips.iter().all(|i| my_ips.contains(i)) {
                continue;
            }
            let ips = if cand_ips.is_empty() {
                String::new()
            } else {
                format!(" It resolves to {}.", cand_ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "))
            };
            findings.push(Finding::new(
                ID,
                "Origin server answers directly, bypassing the CDN",
                Severity::Medium,
                Tier::Passive,
                &cand.host,
                "/",
                Evidence::new(
                    format!("GET {url}"),
                    format!(
                        "{} is fronted by {cdn}, but {} serves the same site (title '{my_title}') with no CDN headers.{ips} \
                         Attackers can use it to skip the CDN's WAF, rate limiting and caching.",
                        ctx.host_name(),
                        cand.host
                    ),
                    None,
                ),
                "Allow inbound traffic to the origin only from the CDN's published IP ranges (firewall/security group), \
                 or require authenticated origin pulls / mTLS / a secret origin header. Remove public DNS records that \
                 point straight at the origin.",
            ));
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn detects_common_cdns() {
        assert_eq!(cdn_signal(&hm(&[("cf-ray", "abc-LHR")])), Some("Cloudflare"));
        assert_eq!(cdn_signal(&hm(&[("server", "cloudflare")])), Some("Cloudflare"));
        assert_eq!(cdn_signal(&hm(&[("x-amz-cf-id", "x")])), Some("CloudFront"));
        assert_eq!(cdn_signal(&hm(&[("via", "1.1 abc.cloudfront.net (CloudFront)")])), Some("CloudFront"));
        assert_eq!(cdn_signal(&hm(&[("x-served-by", "cache-lhr123")])), Some("Fastly"));
        assert_eq!(cdn_signal(&hm(&[("server", "Apache")])), None);
        assert_eq!(cdn_signal(&HeaderMap::new()), None);
    }

    #[test]
    fn title_extraction_normalizes_whitespace() {
        assert_eq!(title_of("<html><TITLE>\n  My  Shop \n</TITLE>").as_deref(), Some("My Shop"));
        assert_eq!(title_of("<title></title>"), None);
        assert_eq!(title_of("no title"), None);
    }
}
