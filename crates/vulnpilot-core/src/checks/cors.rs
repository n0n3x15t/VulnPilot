//! `cors-wildcard-credentials`: send `Origin: https://vulnpilot.probe` to `/` and likely API paths.
//! Flag when the response reflects that origin (or `*`) AND sets `Access-Control-Allow-Credentials: true`.

use async_trait::async_trait;

use super::endpoint_of;
use crate::check::{Check, CheckContext};
use crate::model::{Evidence, Finding, Severity, Tier};

pub struct CorsWildcardCredentials;

pub const ID: &str = "cors-wildcard-credentials";
pub const PROBE_ORIGIN: &str = "https://vulnpilot.probe";
const PATHS: &[&str] = &["/", "/api", "/api/v1/", "/wp-json/"];

#[derive(Debug, PartialEq, Eq)]
pub enum Misconfig {
    /// Server echoed our arbitrary origin back with credentials allowed.
    ReflectedWithCredentials,
    /// `*` together with credentials: invalid per spec, but marks a broken CORS policy.
    WildcardWithCredentials,
}

pub fn analyze(origin: &str, acao: Option<&str>, acac: Option<&str>) -> Option<Misconfig> {
    let creds = acac.is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    if !creds {
        return None;
    }
    match acao.map(str::trim) {
        Some(v) if v == origin => Some(Misconfig::ReflectedWithCredentials),
        Some("*") => Some(Misconfig::WildcardWithCredentials),
        _ => None,
    }
}

#[async_trait]
impl Check for CorsWildcardCredentials {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Passive
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for path in PATHS {
            let url = ctx.url(path);
            let resp = match ctx.client.get_with_headers(&url, ID, &[("Origin", PROBE_ORIGIN)]).await {
                Ok(r) => r,
                Err(e) => {
                    ctx.warn(ID, format!("GET {path} failed: {e}"));
                    continue;
                }
            };
            let acao = resp.header("access-control-allow-origin");
            let acac = resp.header("access-control-allow-credentials");
            let Some(kind) = analyze(PROBE_ORIGIN, acao, acac) else { continue };

            let what = match kind {
                Misconfig::ReflectedWithCredentials => "reflects an arbitrary Origin",
                Misconfig::WildcardWithCredentials => "returns * with credentials allowed",
            };
            findings.push(Finding::new(
                ID,
                "CORS allows any origin with credentials",
                Severity::High,
                Tier::Passive,
                ctx.host_name(),
                endpoint_of(&url),
                Evidence::new(
                    format!("GET {url} (Origin: {PROBE_ORIGIN})"),
                    format!(
                        "Access-Control-Allow-Origin: {}; Access-Control-Allow-Credentials: {}. The server {what}, \
                         so any website can read authenticated responses on behalf of a logged-in user.",
                        acao.unwrap_or("-"),
                        acac.unwrap_or("-")
                    ),
                    None,
                ),
                "Echo Access-Control-Allow-Origin only for an allowlist of exact, trusted origins. Never reflect \
                 the request Origin, and never combine * with Access-Control-Allow-Credentials: true. \
                 Add `Vary: Origin` so caches stay correct.",
            ));
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reflected_origin_with_credentials_is_flagged() {
        assert_eq!(analyze(PROBE_ORIGIN, Some(PROBE_ORIGIN), Some("true")), Some(Misconfig::ReflectedWithCredentials));
    }

    #[test]
    fn wildcard_with_credentials_is_flagged() {
        assert_eq!(analyze(PROBE_ORIGIN, Some("*"), Some("true")), Some(Misconfig::WildcardWithCredentials));
    }

    #[test]
    fn no_credentials_means_no_finding() {
        assert_eq!(analyze(PROBE_ORIGIN, Some(PROBE_ORIGIN), None), None);
        assert_eq!(analyze(PROBE_ORIGIN, Some("*"), Some("false")), None);
    }

    #[test]
    fn allowlisted_other_origin_is_fine() {
        assert_eq!(analyze(PROBE_ORIGIN, Some("https://app.example.com"), Some("true")), None);
        assert_eq!(analyze(PROBE_ORIGIN, None, Some("true")), None);
    }

    #[test]
    fn credentials_header_is_case_and_space_insensitive() {
        assert!(analyze(PROBE_ORIGIN, Some(PROBE_ORIGIN), Some(" True ")).is_some());
    }
}
