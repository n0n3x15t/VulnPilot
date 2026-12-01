//! `email-dns`: resolve DMARC (`_dmarc.<host>`) and SPF (TXT on `<host>`). Flag weak DMARC
//! (`p=none` or no `rua`) and SPF that allows any sender (`+all`, `?all`, or no `all`). Severity Low.
//!
//! Limits, on purpose: `<host>` here is exactly the in-scope name, so a subdomain with no record of
//! its own may inherit DMARC from its parent (the finding says so); and "dangling" `include:` targets
//! are NOT chased, because looking up third-party domains would leave the scope.

use std::net::IpAddr;

use async_trait::async_trait;

use crate::check::{Check, CheckContext};
use crate::model::{Evidence, Finding, Severity, Tier};

pub struct EmailDns;

pub const ID: &str = "email-dns";

#[derive(Debug, PartialEq, Eq)]
pub struct Issue {
    pub text: String,
}

fn issue(t: &str) -> Issue {
    Issue { text: t.to_string() }
}

fn tags(record: &str) -> Vec<(String, String)> {
    record
        .split(';')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect()
}

pub fn analyze_dmarc(records: &[String]) -> Vec<Issue> {
    let dm: Vec<&String> = records.iter().filter(|r| r.trim_start().to_ascii_lowercase().starts_with("v=dmarc1")).collect();
    let Some(rec) = dm.first() else {
        return vec![issue("no DMARC record is published")];
    };
    let mut out = Vec::new();
    if dm.len() > 1 {
        out.push(issue("multiple DMARC records are published (receivers may ignore all of them)"));
    }
    let t = tags(rec);
    match t.iter().find(|(k, _)| k == "p").map(|(_, v)| v.to_ascii_lowercase()) {
        Some(p) if p == "none" => out.push(issue("policy is p=none (monitor only: spoofed mail is still delivered)")),
        Some(p) if p == "quarantine" || p == "reject" => {}
        Some(other) => out.push(issue(&format!("unrecognized policy p={other}"))),
        None => out.push(issue("no p= policy tag")),
    }
    if !t.iter().any(|(k, v)| (k == "rua") && !v.is_empty()) {
        out.push(issue("no rua= tag, so aggregate reports are not collected"));
    }
    out
}

pub fn analyze_spf(records: &[String]) -> Vec<Issue> {
    let spf: Vec<&String> = records.iter().filter(|r| r.trim_start().to_ascii_lowercase().starts_with("v=spf1")).collect();
    if spf.is_empty() {
        return vec![issue("no SPF record is published")];
    }
    let mut out = Vec::new();
    if spf.len() > 1 {
        out.push(issue("multiple SPF records are published (this is a permanent error; SPF fails)"));
    }
    let rec = spf[0].to_ascii_lowercase();
    let terms: Vec<&str> = rec.split_whitespace().collect();
    let has_redirect = terms.iter().any(|t| t.starts_with("redirect="));
    match terms.iter().find(|t| matches!(t.trim_start_matches(['+', '-', '~', '?']), "all")) {
        Some(t) if *t == "all" || *t == "+all" => out.push(issue("SPF ends in +all (any server may send as this domain)")),
        Some(t) if *t == "?all" => out.push(issue("SPF ends in ?all (neutral: no protection)")),
        Some(_) => {} // -all or ~all
        None if has_redirect => {}
        None => out.push(issue("SPF has no `all` mechanism, so unlisted senders are not rejected or soft-failed")),
    }
    out
}

fn has_alpha(hostname: &str) -> bool {
    hostname.parse::<IpAddr>().is_err() && hostname.contains('.')
}

fn finding(ctx: &CheckContext, endpoint: String, title: &str, issues: &[Issue], records: &[String], fix: &str, extra: &str) -> Finding {
    let seen = if records.is_empty() { "none".to_string() } else { records.join(" | ") };
    Finding::new(
        ID,
        title,
        Severity::Low,
        Tier::Passive,
        ctx.host_name(),
        endpoint.clone(),
        Evidence::new(
            format!("DNS TXT {}", endpoint.trim_start_matches("TXT ")),
            format!("{}.{extra} Records seen: {seen}", issues.iter().map(|i| i.text.clone()).collect::<Vec<_>>().join("; ")),
            None,
        ),
        fix,
    )
}

#[async_trait]
impl Check for EmailDns {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Passive
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let hostname = ctx.host.hostname().to_string();
        // IP literals and single-label names have no mail DNS to speak of.
        if !has_alpha(&hostname) {
            return vec![];
        }
        let Some(dns) = &ctx.dns else {
            ctx.warn(ID, "no DNS resolver configured, skipped");
            return vec![];
        };

        let mut findings = Vec::new();
        let subdomain = hostname.matches('.').count() >= 2;

        let dmarc_name = format!("_dmarc.{hostname}");
        match dns.txt(&dmarc_name, ID).await {
            Ok(recs) => {
                let issues = analyze_dmarc(&recs);
                if !issues.is_empty() {
                    let extra = if recs.is_empty() && subdomain {
                        " If this is a subdomain, DMARC may be inherited from the parent domain; verify there."
                    } else {
                        ""
                    };
                    findings.push(finding(
                        ctx,
                        format!("TXT {dmarc_name}"),
                        "Weak or missing DMARC policy",
                        &issues,
                        &recs,
                        "Publish `v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@<your-domain>` and move to `p=reject` once reports show legitimate mail passes.",
                        extra,
                    ));
                }
            }
            Err(e) => ctx.warn(ID, format!("DMARC lookup failed: {e}")),
        }

        match dns.txt(&hostname, ID).await {
            Ok(recs) => {
                let issues = analyze_spf(&recs);
                if !issues.is_empty() {
                    findings.push(finding(
                        ctx,
                        format!("TXT {hostname}"),
                        "Weak or missing SPF record",
                        &issues,
                        &recs.iter().filter(|r| r.to_ascii_lowercase().starts_with("v=spf1")).cloned().collect::<Vec<_>>(),
                        "Publish exactly one SPF record listing only your real senders and end it with `-all` (or `~all` while testing), e.g. `v=spf1 include:_spf.your-provider.com -all`. For domains that send no mail use `v=spf1 -all`.",
                        "",
                    ));
                }
            }
            Err(e) => ctx.warn(ID, format!("SPF lookup failed: {e}")),
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }
    fn texts(i: &[Issue]) -> Vec<&str> {
        i.iter().map(|x| x.text.as_str()).collect()
    }

    #[test]
    fn dmarc_missing() {
        assert_eq!(texts(&analyze_dmarc(&[])), vec!["no DMARC record is published"]);
        assert_eq!(analyze_dmarc(&s(&["something else"])).len(), 1);
    }

    #[test]
    fn dmarc_p_none_and_missing_rua() {
        let i = analyze_dmarc(&s(&["v=DMARC1; p=none"]));
        assert_eq!(i.len(), 2);
        assert!(i[0].text.contains("p=none") && i[1].text.contains("rua"));
    }

    #[test]
    fn dmarc_strong_policy_is_clean() {
        assert!(analyze_dmarc(&s(&["v=DMARC1; p=reject; rua=mailto:d@example.com; pct=100"])).is_empty());
        assert!(analyze_dmarc(&s(&["V=dmarc1;p=quarantine;rua=mailto:d@example.com"])).is_empty());
    }

    #[test]
    fn dmarc_multiple_and_no_policy() {
        assert!(analyze_dmarc(&s(&["v=DMARC1; p=reject; rua=mailto:a@b.c", "v=DMARC1; p=none"])).iter().any(|i| i.text.contains("multiple")));
        assert!(analyze_dmarc(&s(&["v=DMARC1; rua=mailto:a@b.c"])).iter().any(|i| i.text.contains("no p=")));
    }

    #[test]
    fn spf_missing_and_plus_all() {
        assert_eq!(texts(&analyze_spf(&[])), vec!["no SPF record is published"]);
        assert!(analyze_spf(&s(&["v=spf1 +all"]))[0].text.contains("+all"));
        assert!(analyze_spf(&s(&["v=spf1 include:x.example all"]))[0].text.contains("+all"));
        assert!(analyze_spf(&s(&["v=spf1 ?all"]))[0].text.contains("?all"));
    }

    #[test]
    fn spf_hard_and_soft_fail_are_fine() {
        assert!(analyze_spf(&s(&["v=spf1 include:_spf.example.net -all"])).is_empty());
        assert!(analyze_spf(&s(&["v=spf1 mx ~all"])).is_empty());
        assert!(analyze_spf(&s(&["v=spf1 redirect=_spf.example.net"])).is_empty());
    }

    #[test]
    fn spf_without_all_and_duplicates() {
        assert!(analyze_spf(&s(&["v=spf1 mx"]))[0].text.contains("no `all`"));
        assert!(analyze_spf(&s(&["v=spf1 -all", "v=spf1 mx -all"])).iter().any(|i| i.text.contains("multiple")));
    }

    #[test]
    fn ip_literals_and_bare_names_are_skipped() {
        assert!(!has_alpha("127.0.0.1"));
        assert!(!has_alpha("localhost"));
        assert!(has_alpha("example.com"));
    }
}
