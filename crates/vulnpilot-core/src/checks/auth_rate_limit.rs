//! `auth-rate-limit` (active tier): a small timed burst of GETs to the login page. If nothing pushes back
//! (no 429/503, no `Retry-After`, no change of behaviour) a Medium finding is raised. It NEVER submits credentials.
//!
//! Honest limits, repeated in the finding: ten GETs at a polite rate are far below the threshold of most rate
//! limiters, and a GET cannot show whether LOGIN ATTEMPTS are throttled. So this is a low-confidence signal that
//! the login page is not protected by any throttling at all, not proof that brute-force is possible.

use async_trait::async_trait;

use super::common::discover_login;
use crate::check::{Check, CheckContext};
use crate::model::{Evidence, Finding, Severity, Tier};

pub struct AuthRateLimit;

pub const ID: &str = "auth-rate-limit";
pub const BURST: usize = 10;

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Throttled(String),
    NoThrottling,
}

/// `observed`: `(status, has Retry-After)` per request, in order. Pure.
pub fn analyze(observed: &[(u16, bool)]) -> Verdict {
    if let Some((i, (s, _))) = observed.iter().enumerate().find(|(_, (s, ra))| *s == 429 || *s == 503 || *ra) {
        return Verdict::Throttled(format!("request {} returned HTTP {s} or a Retry-After header", i + 1));
    }
    // behaviour changed mid-burst (e.g. 200 then 403 from a WAF)
    if let Some(first) = observed.first().map(|(s, _)| *s) {
        if let Some((i, (s, _))) = observed.iter().enumerate().find(|(_, (s, _))| *s != first) {
            return Verdict::Throttled(format!("the answer changed from HTTP {first} to {s} at request {}", i + 1));
        }
    }
    Verdict::NoThrottling
}

#[async_trait]
impl Check for AuthRateLimit {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Active
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let Some(login) = discover_login(ctx, ID).await else { return vec![] };

        let started = std::time::Instant::now();
        let mut observed: Vec<(u16, bool)> = Vec::new();
        for _ in 0..BURST {
            if ctx.client.is_stopped() {
                ctx.warn(ID, "stopped during the burst");
                return vec![];
            }
            match ctx.client.get(&login.url, ID).await {
                Ok(r) => observed.push((r.status, r.headers.contains_key("retry-after"))),
                Err(e) => {
                    ctx.warn(ID, format!("burst request failed: {e}"));
                    return vec![];
                }
            }
        }
        let secs = started.elapsed().as_secs_f32().max(0.01);
        if let Verdict::Throttled(_) = analyze(&observed) {
            return vec![];
        }

        let statuses: Vec<String> = observed.iter().map(|(s, _)| s.to_string()).collect();
        vec![Finding::new(
            ID,
            "No throttling observed on the login page (low confidence)",
            Severity::Medium,
            Tier::Active,
            ctx.host_name(),
            login.path.clone(),
            Evidence::new(
                format!("GET {} x{BURST}", login.url),
                format!(
                    "{BURST} requests in {secs:.1}s (about {:.1}/s) all answered without any 429/503, Retry-After or change of behaviour (statuses: {}). \
                     Limits of this probe: it only sends GETs and never submits credentials, so it cannot show whether login ATTEMPTS are throttled, \
                     and {BURST} polite requests are below the threshold of many rate limiters. Treat this as a prompt to check, not as proof.",
                    BURST as f32 / secs,
                    statuses.join(" ")
                ),
                None,
            ),
            "Rate-limit authentication per account and per IP (for example 5 failures per minute) with exponential back-off or temporary lockout, \
             add MFA, and consider a CAPTCHA after repeated failures. Enforce it server-side or at the WAF, and return 429 with Retry-After. \
             Then verify with a controlled test against YOUR OWN test account (this tool will not guess passwords).",
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_200s_mean_no_throttling_observed() {
        assert_eq!(analyze(&[(200, false); 10]), Verdict::NoThrottling);
        assert_eq!(analyze(&[]), Verdict::NoThrottling);
    }

    #[test]
    fn a_429_or_503_or_retry_after_is_throttling() {
        let mut v = vec![(200, false); 10];
        v[6] = (429, false);
        assert!(matches!(analyze(&v), Verdict::Throttled(m) if m.contains("request 7")));
        assert!(matches!(analyze(&[(200, false), (503, false)]), Verdict::Throttled(_)));
        assert!(matches!(analyze(&[(200, true)]), Verdict::Throttled(_)));
    }

    #[test]
    fn behaviour_changing_mid_burst_counts_as_pushback() {
        assert!(matches!(analyze(&[(200, false), (200, false), (403, false)]), Verdict::Throttled(m) if m.contains("200 to 403")));
    }
}
