//! Domain-registration expiry via RDAP (the modern, JSON successor to WHOIS).
//!
//! **This is the one deliberate exception to "only in-scope hosts".** Every other outbound request in VulnPilot
//! goes through the `ScopedClient` to a host in the scope file. An RDAP lookup instead contacts a public
//! **registry** server (via the `rdap.org` redirector), which is not your host and cannot be in scope. So it is:
//!
//! * **opt-in** — it only runs when you explicitly ask for it (`vulnpilot-cli rdap <host>`), never as part of a
//!   scan or a normal recon;
//! * **narrow** — it only ever fetches `…/domain/<your-domain>` from RDAP infrastructure, and only for a host
//!   that is already in your scope file;
//! * **Tor-aware and fail-closed** — in Tor mode the request goes through Tor, and if Tor is not connected the
//!   lookup fails rather than leaking your IP;
//! * **audit-logged** — like every other request.
//!
//! The parsing is pure and unit-tested; the single lookup is the only network call.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;

use crate::audit::AuditLog;
use crate::model::{Evidence, Finding, Severity, Tier};

pub const ID: &str = "rdap";

#[derive(Debug, Clone, Default, Serialize)]
pub struct RdapInfo {
    pub domain: String,
    pub registrar: Option<String>,
    pub registered: Option<String>,
    pub expires: Option<String>,
    pub days_left: Option<i64>,
    pub statuses: Vec<String>,
}

/// A few multi-label public suffixes, so `example.co.uk` resolves to `example.co.uk`, not `co.uk`. Not the full
/// Public Suffix List (that would be a large dependency); covers the common cases and is safe otherwise.
const MULTI_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "gov.uk", "ac.uk", "co.jp", "or.jp", "ne.jp", "com.au", "net.au", "org.au", "co.nz",
    "com.br", "com.cn", "com.mx", "co.in", "co.za", "com.sg", "com.tr", "co.kr", "com.hk",
];

/// The registrable domain (eTLD+1) for a host name. Strips a leading `www.` and keeps the last two labels,
/// or three when the last two are a known multi-label suffix.
pub fn registrable_domain(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host.to_string();
    }
    let last2 = labels[labels.len() - 2..].join(".");
    let take = if MULTI_SUFFIXES.contains(&last2.as_str()) { 3 } else { 2 };
    labels[labels.len().saturating_sub(take)..].join(".")
}

/// Parse an RDAP domain response into the fields we care about. Pure.
pub fn parse(domain: &str, body: &str, now: OffsetDateTime) -> Result<RdapInfo> {
    let v: Value = serde_json::from_str(body).context("RDAP response was not JSON")?;
    let mut info = RdapInfo { domain: domain.to_string(), ..Default::default() };

    if let Some(events) = v.get("events").and_then(Value::as_array) {
        for e in events {
            let action = e.get("eventAction").and_then(Value::as_str).unwrap_or("");
            let date = e.get("eventDate").and_then(Value::as_str).map(str::to_string);
            match action {
                "expiration" => info.expires = date,
                "registration" => info.registered = date,
                _ => {}
            }
        }
    }
    info.statuses = v.get("status").and_then(Value::as_array).map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default();

    // registrar: the entity whose roles include "registrar"
    if let Some(entities) = v.get("entities").and_then(Value::as_array) {
        for ent in entities {
            let is_registrar = ent.get("roles").and_then(Value::as_array).map(|r| r.iter().any(|x| x.as_str() == Some("registrar"))).unwrap_or(false);
            if is_registrar {
                info.registrar = vcard_name(ent).or_else(|| ent.get("handle").and_then(Value::as_str).map(str::to_string));
                break;
            }
        }
    }

    if let Some(exp) = &info.expires {
        if let Ok(when) = OffsetDateTime::parse(exp, &time::format_description::well_known::Rfc3339) {
            info.days_left = Some((when - now).whole_days());
        }
    }
    Ok(info)
}

/// Pull the formatted name out of a jCard (`vcardArray`) entity.
fn vcard_name(ent: &Value) -> Option<String> {
    let arr = ent.get("vcardArray")?.as_array()?.get(1)?.as_array()?;
    for field in arr {
        let f = field.as_array()?;
        if f.first().and_then(Value::as_str) == Some("fn") {
            return f.get(3).and_then(Value::as_str).map(str::to_string);
        }
    }
    None
}

/// Findings from an RDAP result: an expired or soon-to-expire registration is the point of the check.
pub fn findings(host: &str, info: &RdapInfo) -> Vec<Finding> {
    let Some(days) = info.days_left else { return Vec::new() };
    let fin = |sev, title: &str, note: String, fix: &str| Finding::new("domain-expiry", title, sev, Tier::Passive, host, "(domain registration)", Evidence::new(format!("RDAP {}", info.domain), note, None), fix);
    if days < 0 {
        vec![fin(Severity::High, "Domain registration expired", format!("the registration for {} expired {} day(s) ago ({})", info.domain, -days, info.expires.clone().unwrap_or_default()), "Renew the domain immediately before someone else can register it.")]
    } else if days < 30 {
        vec![fin(Severity::Medium, "Domain registration expiring soon", format!("the registration for {} expires in {} day(s) ({})", info.domain, days, info.expires.clone().unwrap_or_default()), "Renew the domain and enable auto-renew and a registrar lock.")]
    } else {
        Vec::new()
    }
}

/// Look up one domain's registration via RDAP. Builds a Tor-aware, fail-closed client that only contacts the
/// RDAP redirector (and the registry it redirects to). Audit-logged. This is the one out-of-scope request.
pub async fn lookup(host: &str, audit: &AuditLog) -> Result<RdapInfo> {
    let domain = registrable_domain(host);
    let url = format!("https://rdap.org/domain/{domain}");
    let builder = reqwest::Client::builder().user_agent("VulnPilot-RDAP").timeout(std::time::Duration::from_secs(20)).redirect(reqwest::redirect::Policy::limited(5));
    let client = crate::tor::apply(builder)?.build().context("building the RDAP client")?;

    audit.record("GET", "rdap.org", &format!("/domain/{domain}"), ID, "START (out-of-scope registry lookup)");
    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            audit.record("GET", "rdap.org", &format!("/domain/{domain}"), ID, "ERROR");
            bail!("RDAP request failed: {e}");
        }
    };
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    audit.record("GET", "rdap.org", &format!("/domain/{domain}"), ID, &format!("{}", status.as_u16()));
    if !status.is_success() {
        bail!("RDAP lookup for {domain} returned {status}");
    }
    parse(&domain, &body, OffsetDateTime::now_utc())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domain_handles_subdomains_and_multi_suffixes() {
        assert_eq!(registrable_domain("www.example.com"), "example.com");
        assert_eq!(registrable_domain("app.staging.example.com"), "example.com");
        assert_eq!(registrable_domain("shop.example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("example.com"), "example.com");
    }

    const RDAP: &str = r#"{
      "objectClassName":"domain","ldhName":"example.com",
      "status":["client transfer prohibited"],
      "events":[
        {"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"},
        {"eventAction":"expiration","eventDate":"2025-08-13T04:00:00Z"}
      ],
      "entities":[{"roles":["registrar"],"handle":"376","vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","RESERVED-Internet Assigned Numbers Authority"]]]}]
    }"#;

    #[test]
    fn parse_pulls_expiry_registrar_and_days() {
        let now = OffsetDateTime::parse("2025-08-01T00:00:00Z", &time::format_description::well_known::Rfc3339).unwrap();
        let info = parse("example.com", RDAP, now).unwrap();
        assert_eq!(info.expires.as_deref(), Some("2025-08-13T04:00:00Z"));
        assert_eq!(info.days_left, Some(12));
        assert!(info.registrar.as_deref().unwrap().contains("Internet Assigned Numbers"));
        assert!(info.statuses.iter().any(|s| s.contains("transfer prohibited")));
    }

    #[test]
    fn findings_fire_on_expiry_windows() {
        let soon = RdapInfo { domain: "x.com".into(), days_left: Some(10), expires: Some("2025-01-01".into()), ..Default::default() };
        assert_eq!(findings("x.com", &soon)[0].severity, Severity::Medium);
        let gone = RdapInfo { domain: "x.com".into(), days_left: Some(-3), ..Default::default() };
        assert_eq!(findings("x.com", &gone)[0].severity, Severity::High);
        let fine = RdapInfo { domain: "x.com".into(), days_left: Some(200), ..Default::default() };
        assert!(findings("x.com", &fine).is_empty());
    }
}
