//! Alerting: only NEW or ESCALATED findings alert (the "before anyone finds them" loop). Resolved and
//! still-open findings never do. Messages are built once ([`AlertMessage`]) and rendered per sink, so an
//! email sink (e.g. `lettre`) can be added later without touching the diff or the message logic.
//!
//! Alert text mirrors untrusted scan output, so it is escaped for the destination, and it carries only a
//! title, severity, location and score. Evidence and snippets are never sent.
//!
//! The webhook URL is a secret: it is never logged, never put in an error, and never written to reports.
//! Alerts go to the user's configured webhook, not to a scan target, so they do not use `ScopedClient`.

use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use serde::Deserialize;
use url::Url;

use crate::diff::ScanDiff;
use crate::kev::KevEntry;
use crate::model::{Finding, Severity};
use crate::report::ScanReport;
use crate::scoring;
use crate::store_feeds::KevMatch;

const MAX_LINES: usize = 15;
const MAX_TEXT: usize = 160;

// ---- configuration --------------------------------------------------------------------------------

#[derive(Clone)]
pub struct AlertConfig {
    pub slack_webhook: Option<String>,
    pub min_severity: Severity,
    /// Also send a plain "new KEV entries" digest after a `kev sync`, even if nothing matches you.
    pub kev_digest: bool,
}

impl std::fmt::Debug for AlertConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertConfig")
            .field("slack_webhook", &self.slack_webhook.as_ref().map(|_| "[redacted]"))
            .field("min_severity", &self.min_severity)
            .field("kev_digest", &self.kev_digest)
            .finish()
    }
}

#[derive(Deserialize, Default)]
struct FileConfig {
    #[serde(default)]
    slack_webhook: Option<String>,
    #[serde(default)]
    alert_min_severity: Option<Severity>,
    #[serde(default)]
    kev_digest: Option<bool>,
}

impl AlertConfig {
    pub fn disabled() -> Self {
        AlertConfig { slack_webhook: None, min_severity: Severity::Low, kev_digest: true }
    }

    /// Read `config.yaml` (optional), then let `VULNPILOT_SLACK_WEBHOOK` / `VULNPILOT_ALERT_MIN_SEVERITY`
    /// override. Returns warnings (e.g. the file is readable by other users).
    ///
    /// Note: scheduled launchd jobs do NOT inherit your shell environment, so a scheduled scan needs the
    /// webhook in the config file, not only in an exported variable.
    pub fn load(path: &Path) -> Result<(AlertConfig, Vec<String>)> {
        let mut warnings = Vec::new();
        let file: FileConfig = match std::fs::read_to_string(path) {
            Ok(s) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(m) = std::fs::metadata(path) {
                        if m.permissions().mode() & 0o077 != 0 && s.contains("slack_webhook") {
                            warnings.push(format!("{} holds a webhook secret but is readable by other users; run: chmod 600 {}", path.display(), path.display()));
                        }
                    }
                }
                serde_yaml::from_str(&s).with_context(|| format!("invalid config file {}", path.display()))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileConfig::default(),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        let slack_webhook = std::env::var("VULNPILOT_SLACK_WEBHOOK").ok().filter(|s| !s.trim().is_empty()).or(file.slack_webhook);
        let min_severity = match std::env::var("VULNPILOT_ALERT_MIN_SEVERITY").ok() {
            Some(v) => serde_json::from_value(serde_json::Value::String(v.to_lowercase()))
                .map_err(|_| anyhow!("VULNPILOT_ALERT_MIN_SEVERITY must be one of info, low, medium, high, critical"))?,
            None => file.alert_min_severity.unwrap_or(Severity::Low),
        };
        Ok((AlertConfig { slack_webhook, min_severity, kev_digest: file.kev_digest.unwrap_or(true) }, warnings))
    }
}

// ---- message --------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AlertLine {
    /// Short labels, most important first: `["Critical", "KEV", "up from Low"]`.
    pub tags: Vec<String>,
    pub title: String,
    pub location: String,
    /// An extra line (KEV due date and required action, ...).
    pub detail: Option<String>,
    pub score: Option<f32>,
}

#[derive(Debug, Clone)]
pub struct AlertMessage {
    /// Any exploited-in-the-wild (KEV) item makes the whole alert urgent.
    pub urgent: bool,
    pub headline: String,
    pub lines: Vec<AlertLine>,
    /// Items beyond `MAX_LINES`.
    pub more: usize,
    pub footer: String,
}

fn clip(s: &str) -> String {
    let flat: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if flat.chars().count() <= MAX_TEXT {
        flat
    } else {
        let mut o: String = flat.chars().take(MAX_TEXT).collect();
        o.push('…');
        o
    }
}

fn line_for(f: &Finding, from: Option<Severity>) -> AlertLine {
    let mut tags = vec![f.severity.label().to_string()];
    if f.kev {
        tags.push("KEV".into());
    }
    if let Some(from) = from {
        tags.push(format!("up from {}", from.label()));
    }
    AlertLine { tags, title: clip(&f.title), location: clip(&f.location()), detail: None, score: Some(f.score) }
}

/// `None` when nothing is new or escalated at or above `min` (KEV items always count).
pub fn build_scan_alert(report: &ScanReport, diff: &ScanDiff, min: Severity) -> Option<AlertMessage> {
    let worth = |f: &Finding| f.severity >= min || f.kev;

    let mut items: Vec<(&Finding, Option<Severity>)> = Vec::new();
    for h in &diff.hosts {
        items.extend(h.new.iter().filter(|f| worth(f)).map(|f| (f, None)));
        items.extend(h.escalated.iter().filter(|e| worth(&e.finding)).map(|e| (&e.finding, Some(e.from))));
    }
    if items.is_empty() {
        return None;
    }
    let n_new = items.iter().filter(|(_, from)| from.is_none()).count();
    let n_esc = items.len() - n_new;

    // Same "fix first" order as the report: KEV first, then score.
    let order = |a: &(&Finding, Option<Severity>), b: &(&Finding, Option<Severity>)| {
        let ranked = scoring::rank([a.0, b.0]);
        if std::ptr::eq(ranked[0], a.0) { std::cmp::Ordering::Less } else { std::cmp::Ordering::Greater }
    };
    items.sort_by(order);

    let urgent = items.iter().any(|(f, _)| f.kev);
    let kev_n = items.iter().filter(|(f, _)| f.kev).count();
    let first_scan = !diff.hosts.is_empty() && diff.hosts.iter().filter(|h| h.assessed).all(|h| h.first_scan);

    let mut parts = Vec::new();
    if n_new > 0 {
        parts.push(format!("{n_new} new"));
    }
    if n_esc > 0 {
        parts.push(format!("{n_esc} escalated"));
    }
    let who = if report.mode == "audit" { "VulnPilot dependency audit" } else { "VulnPilot" };
    let headline = if urgent {
        format!("FIX ASAP: {kev_n} exploited-in-the-wild finding(s) ({})", parts.join(", "))
    } else if first_scan {
        format!("{who} baseline: {} finding(s) to review", parts.join(", "))
    } else {
        format!("{who}: {} finding(s)", parts.join(", "))
    };

    let more = items.len().saturating_sub(MAX_LINES);
    let lines = items.iter().take(MAX_LINES).map(|(f, from)| line_for(f, *from)).collect();
    let resolved = diff.resolved_findings().len();
    let still = diff.still_open_findings().len();
    let footer = format!(
        "{} host(s) scanned · {resolved} resolved · {still} still open · scan #{}",
        report.hosts.len(),
        diff.scan_id
    );
    Some(AlertMessage { urgent, headline, lines, more, footer })
}

impl AlertMessage {
    pub fn test() -> AlertMessage {
        AlertMessage {
            urgent: false,
            headline: "VulnPilot test alert".into(),
            lines: vec![AlertLine {
                tags: vec!["Info".into()],
                title: "If you can read this, alerts are working.".into(),
                location: "vulnpilot-cli alert test".into(),
                detail: None,
                score: None,
            }],
            more: 0,
            footer: "No scan data was sent.".into(),
        }
    }

    /// Destination-neutral text (for a future email sink or logs).
    pub fn to_plain(&self) -> String {
        let mut s = format!("{}\n\n", self.headline);
        for l in &self.lines {
            s.push_str(&format!("- [{}] {} ({}{})", l.tags.join(", "), l.title, l.location, l.score.map(|x| format!(", score {x:.1}")).unwrap_or_default()));
            if let Some(d) = &l.detail {
                s.push_str(&format!("\n    {d}"));
            }
            s.push('\n');
        }
        if self.more > 0 {
            s.push_str(&format!("... and {} more\n", self.more));
        }
        s.push_str(&format!("\n{}\n", self.footer));
        s
    }
}

// ---- KEV alerts -----------------------------------------------------------------------------------

/// Always urgent: a CVE on the CISA KEV list affects something you run.
pub fn build_kev_match_alert(matches: &[&KevMatch]) -> Option<AlertMessage> {
    if matches.is_empty() {
        return None;
    }
    let headline = if let [m] = matches {
        format!("FIX ASAP: {} is exploited in the wild and affects {} ({})", m.cve, clip(&m.subject), clip(&m.location))
    } else {
        format!("FIX ASAP: {} exploited-in-the-wild CVEs affect what you run", matches.len())
    };
    let lines = matches
        .iter()
        .take(MAX_LINES)
        .map(|m| {
            let mut tags = vec!["KEV".to_string()];
            if m.info.ransomware {
                tags.push("ransomware campaigns".into());
            }
            let mut detail = Vec::new();
            if let Some(d) = &m.info.due_date {
                detail.push(format!("CISA due date {d}"));
            }
            if let Some(f) = &m.fixed_version {
                detail.push(format!("upgrade to >= {f}"));
            }
            if let Some(a) = m.info.required_action.as_deref().filter(|a| !a.is_empty()) {
                detail.push(clip(a));
            }
            AlertLine {
                tags,
                title: format!("{} · {}", m.cve, clip(&m.subject)),
                location: clip(&m.location),
                detail: (!detail.is_empty()).then(|| detail.join(" · ")),
                score: None,
            }
        })
        .collect();
    Some(AlertMessage {
        urgent: true,
        headline,
        lines,
        more: matches.len().saturating_sub(MAX_LINES),
        footer: "Source: CISA Known Exploited Vulnerabilities catalog. Due dates are CISA's.".into(),
    })
}

/// Plain awareness digest of entries first imported by this `kev sync` (even if none affect you).
pub fn build_kev_digest(new_entries: &[KevEntry]) -> Option<AlertMessage> {
    if new_entries.is_empty() {
        return None;
    }
    let lines = new_entries
        .iter()
        .take(MAX_LINES)
        .map(|e| AlertLine {
            tags: vec!["New KEV".into()],
            title: format!("{} · {} {}: {}", e.cve, clip(&e.vendor), clip(&e.product), clip(&e.name)),
            location: e.date_added.as_deref().map(|d| format!("added {d}")).unwrap_or_default(),
            detail: e.due_date.as_deref().map(|d| format!("CISA due date {d}")),
            score: None,
        })
        .collect();
    Some(AlertMessage {
        urgent: false,
        headline: format!("CISA KEV: {} new exploited-in-the-wild CVE(s) added", new_entries.len()),
        lines,
        more: new_entries.len().saturating_sub(MAX_LINES),
        footer: "Digest only. Anything that affects software you run is sent separately as FIX ASAP.".into(),
    })
}

// ---- slack ----------------------------------------------------------------------------------------

/// Slack mrkdwn treats `&`, `<` and `>` specially (`<!channel>`, `<http://evil|click>`): escape all three.
pub fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

pub fn slack_payload(m: &AlertMessage) -> serde_json::Value {
    let mut body = String::new();
    for l in &m.lines {
        let mut tags = String::new();
        for (i, t) in l.tags.iter().enumerate() {
            let t = slack_escape(t);
            match (i, t.as_str()) {
                (0, _) => tags.push_str(&format!("*{t}*")),
                (_, "KEV") => tags.push_str(" · *KEV*"),
                _ => tags.push_str(&format!(" · {t}")),
            }
        }
        body.push_str(&format!(
            "• {tags}: {} — `{}`{}\n",
            slack_escape(&l.title),
            slack_escape(&l.location).replace('`', "'"),
            l.score.map(|x| format!(" (score {x:.1})")).unwrap_or_default()
        ));
        if let Some(d) = &l.detail {
            body.push_str(&format!("    _{}_\n", slack_escape(d)));
        }
    }
    if m.more > 0 {
        body.push_str(&format!("_…and {} more_\n", m.more));
    }
    // `plain_text` is not parsed for mentions, but the headline carries untrusted text, so do not rely on
    // that: swap angle brackets for look-alikes.
    let header: String = m.headline.chars().take(150).map(|c| match c { '<' => '‹', '>' => '›', c => c }).collect();
    serde_json::json!({
        "text": slack_escape(&m.headline),
        "blocks": [
            { "type": "header", "text": { "type": "plain_text", "text": header } },
            { "type": "section", "text": { "type": "mrkdwn", "text": body.chars().take(2900).collect::<String>() } },
            { "type": "context", "elements": [ { "type": "mrkdwn", "text": slack_escape(&m.footer) } ] }
        ]
    })
}

#[async_trait]
pub trait AlertSink: Send + Sync {
    fn name(&self) -> &'static str;
    async fn send(&self, msg: &AlertMessage) -> Result<()>;
}

pub struct SlackSink {
    url: Url,
    http: reqwest::Client,
}

impl std::fmt::Debug for SlackSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlackSink { url: [redacted] }")
    }
}

/// HTTPS only (plain HTTP is allowed solely for loopback, so tests can use a local receiver).
pub fn validate_webhook(raw: &str) -> Result<Url> {
    // Deliberately vague errors: the URL is a secret and must not be echoed.
    let url = Url::parse(raw.trim()).map_err(|_| anyhow!("the Slack webhook is not a valid URL"))?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1") | Some("localhost") | Some("[::1]"));
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => bail!("the Slack webhook must use https"),
    }
    if !url.username().is_empty() || url.password().is_some() || url.host_str().is_none() {
        bail!("the Slack webhook URL is malformed");
    }
    Ok(url)
}

impl SlackSink {
    pub fn new(webhook: &str) -> Result<SlackSink> {
        let url = validate_webhook(webhook)?;
        let http = crate::tor::apply(
            reqwest::Client::builder().user_agent(crate::client::USER_AGENT).timeout(Duration::from_secs(10)).redirect(reqwest::redirect::Policy::none()),
        )?
        .build()?;
        Ok(SlackSink { url, http })
    }
}

#[async_trait]
impl AlertSink for SlackSink {
    fn name(&self) -> &'static str {
        "slack"
    }

    async fn send(&self, msg: &AlertMessage) -> Result<()> {
        let resp = self
            .http
            .post(self.url.clone())
            .header("content-type", "application/json")
            .body(slack_payload(msg).to_string())
            .send()
            .await
            .map_err(|e| anyhow!("slack request failed: {}", e.without_url()))?;
        if !resp.status().is_success() {
            bail!("slack webhook returned HTTP {}", resp.status().as_u16());
        }
        Ok(())
    }
}

pub fn sinks_from_config(cfg: &AlertConfig) -> Result<Vec<Box<dyn AlertSink>>> {
    let mut sinks: Vec<Box<dyn AlertSink>> = Vec::new();
    if let Some(url) = &cfg.slack_webhook {
        sinks.push(Box::new(SlackSink::new(url)?));
    }
    Ok(sinks)
}

/// Send to every sink. A failing sink never stops the others or the scan.
pub async fn dispatch(sinks: &[Box<dyn AlertSink>], msg: &AlertMessage) -> Vec<(&'static str, Result<()>)> {
    let mut out = Vec::new();
    for s in sinks {
        out.push((s.name(), s.send(msg).await));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{Escalation, HostDiff};
    use crate::model::{Evidence, Tier};
    use crate::scanner::HostResult;
    use time::OffsetDateTime;

    fn f(title: &str, sev: Severity, score: f32, kev: bool) -> Finding {
        let mut x = Finding::new("c", title, sev, Tier::Passive, "h.test", "/p", Evidence::new("r", "SECRET-EVIDENCE", Some("SECRET-SNIPPET")), "fix");
        x.score = score;
        x.kev = kev;
        x
    }

    fn report() -> ScanReport {
        let h = HostResult { host: "h.test".into(), reachable: true, skipped_checks: vec![], errors: vec![], checks_completed: vec![], notes: vec![], manual_review: vec![], findings: vec![] };
        ScanReport::new("passive", OffsetDateTime::now_utc(), vec![h], vec![])
    }

    fn diff(new: Vec<Finding>, esc: Vec<Escalation>, first_scan: bool) -> ScanDiff {
        ScanDiff { scan_id: 7, hosts: vec![HostDiff { host: "h.test".into(), assessed: true, first_scan, new, escalated: esc, ..Default::default() }] }
    }

    #[test]
    fn nothing_new_means_no_alert() {
        let d = ScanDiff {
            scan_id: 2,
            hosts: vec![HostDiff {
                host: "h.test".into(),
                assessed: true,
                still_open: vec![f("old", Severity::Critical, 10.0, false)],
                resolved: vec![f("fixed", Severity::High, 7.5, false)],
                ..Default::default()
            }],
        };
        assert!(build_scan_alert(&report(), &d, Severity::Low).is_none(), "resolved and still-open findings never alert");
    }

    #[test]
    fn min_severity_filters_but_kev_always_alerts() {
        let d = diff(vec![f("low one", Severity::Low, 2.5, false), f("info one", Severity::Info, 1.0, false)], vec![], false);
        assert!(build_scan_alert(&report(), &d, Severity::Medium).is_none());
        let m = build_scan_alert(&report(), &d, Severity::Low).unwrap();
        assert_eq!(m.lines.len(), 1);
        assert_eq!(m.lines[0].title, "low one");

        let d = diff(vec![f("kev info", Severity::Info, 1.0, true)], vec![], false);
        let m = build_scan_alert(&report(), &d, Severity::Critical).unwrap();
        assert!(m.urgent && m.headline.starts_with("FIX ASAP"));
    }

    #[test]
    fn escalations_alert_and_say_where_they_came_from() {
        let esc = Escalation { finding: f("worse", Severity::High, 7.5, false), from: Severity::Low, became_kev: false };
        let m = build_scan_alert(&report(), &diff(vec![], vec![esc], false), Severity::Low).unwrap();
        assert!(m.lines[0].tags.contains(&"up from Low".to_string()));
        assert!(m.headline.contains("1 escalated"));
        assert!(m.to_plain().contains("up from Low"));
    }

    #[test]
    fn lines_are_ranked_kev_first_then_score_and_capped() {
        let mut new = vec![f("mid", Severity::Medium, 5.0, false), f("kev", Severity::Low, 1.0, true), f("high", Severity::High, 9.0, false)];
        for i in 0..20 {
            new.push(f(&format!("filler {i}"), Severity::Low, 0.5, false));
        }
        let m = build_scan_alert(&report(), &diff(new, vec![], false), Severity::Low).unwrap();
        assert_eq!(m.lines[0].title, "kev");
        assert_eq!(m.lines[1].title, "high");
        assert_eq!(m.lines.len(), MAX_LINES);
        assert_eq!(m.more, 23 - MAX_LINES);
    }

    #[test]
    fn first_scan_is_labelled_a_baseline() {
        let m = build_scan_alert(&report(), &diff(vec![f("x", Severity::High, 7.5, false)], vec![], true), Severity::Low).unwrap();
        assert!(m.headline.contains("baseline"), "{}", m.headline);
    }

    #[test]
    fn evidence_and_snippets_never_leave_the_machine() {
        let m = build_scan_alert(&report(), &diff(vec![f("t", Severity::High, 7.5, false)], vec![], false), Severity::Low).unwrap();
        let text = format!("{} {}", m.to_plain(), slack_payload(&m));
        assert!(!text.contains("SECRET-EVIDENCE") && !text.contains("SECRET-SNIPPET"));
    }

    #[test]
    fn slack_text_is_escaped_so_scan_output_cannot_ping_or_link() {
        let evil = "<!channel> <http://evil.example|click me> & `x`";
        let m = build_scan_alert(&report(), &diff(vec![f(evil, Severity::High, 7.5, false)], vec![], false), Severity::Low).unwrap();
        let p = slack_payload(&m).to_string();
        assert!(!p.contains("<!channel>") && !p.contains("<http://evil"), "{p}");
        assert!(p.contains("&lt;!channel&gt;") && p.contains("&amp;"));
    }

    #[test]
    fn webhook_validation_is_strict_and_does_not_echo_the_url() {
        assert!(validate_webhook("https://hooks.slack.com/services/T000/B000/XXXX").is_ok());
        assert!(validate_webhook("http://127.0.0.1:9999/hook").is_ok());
        for bad in ["http://hooks.slack.com/services/x", "ftp://x.example/y", "not a url", "https://user:pw@hooks.slack.com/x", "file:///etc/passwd"] {
            let err = validate_webhook(bad).err().unwrap_or_else(|| panic!("{bad} must be rejected")).to_string();
            assert!(!err.contains("hooks.slack.com") && !err.contains("pw"), "error leaked the URL: {err}");
        }
    }

    #[test]
    fn config_debug_redacts_the_webhook() {
        let c = AlertConfig { slack_webhook: Some("https://hooks.slack.com/services/SECRET".into()), min_severity: Severity::Low, kev_digest: true };
        let s = format!("{c:?}");
        assert!(!s.contains("SECRET") && s.contains("redacted"));
        assert!(!format!("{:?}", SlackSink::new("https://hooks.slack.com/services/SECRET").unwrap()).contains("SECRET"));
    }

    #[test]
    fn config_file_parses_and_env_does_not_leak_between_tests() {
        let dir = std::env::temp_dir().join(format!("vp-cfg-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.yaml");
        std::fs::write(&p, "slack_webhook: https://hooks.slack.com/services/A/B/C\nalert_min_severity: medium\n").unwrap();
        let (c, _w) = AlertConfig::load(&p).unwrap();
        // (VULNPILOT_* env vars are unset in the test environment, so the file values apply)
        if std::env::var("VULNPILOT_SLACK_WEBHOOK").is_err() {
            assert_eq!(c.min_severity, Severity::Medium);
            assert!(c.slack_webhook.is_some());
        }
        let (none, _) = AlertConfig::load(&dir.join("missing.yaml")).unwrap();
        if std::env::var("VULNPILOT_SLACK_WEBHOOK").is_err() {
            assert!(none.slack_webhook.is_none());
        }
        std::fs::write(&p, "alert_min_severity: nonsense\n").unwrap();
        assert!(AlertConfig::load(&p).is_err());
    }

    // ---- KEV alerts ----

    fn kev_match(cve: &str, subject: &str, due: Option<&str>, fixed: Option<&str>, ransomware: bool) -> KevMatch {
        KevMatch {
            cve: cve.into(),
            kind: crate::store_feeds::MatchKind::Package,
            subject: subject.into(),
            location: "project web".into(),
            fixed_version: fixed.map(String::from),
            info: crate::threat::KevInfo { due_date: due.map(String::from), required_action: Some("Apply updates per vendor instructions.".into()), ransomware, ..Default::default() },
            epss: None,
            key: format!("pkg|{cve}"),
        }
    }

    #[test]
    fn a_single_kev_match_is_urgent_and_names_cve_subject_due_date_and_fix() {
        let m = kev_match("CVE-2099-0001", "npm lodash 4.17.15", Some("2026-12-15"), Some("4.17.21"), false);
        let msg = build_kev_match_alert(&[&m]).unwrap();
        assert!(msg.urgent);
        assert_eq!(msg.headline, "FIX ASAP: CVE-2099-0001 is exploited in the wild and affects npm lodash 4.17.15 (project web)");
        let d = msg.lines[0].detail.as_deref().unwrap();
        assert!(d.contains("2026-12-15") && d.contains("upgrade to >= 4.17.21") && d.contains("Apply updates"), "{d}");
        assert!(build_kev_match_alert(&[]).is_none());
    }

    #[test]
    fn several_kev_matches_collapse_into_one_urgent_alert_and_flag_ransomware() {
        let a = kev_match("CVE-2099-0001", "a", None, None, true);
        let b = kev_match("CVE-2099-0002", "b", None, None, false);
        let msg = build_kev_match_alert(&[&a, &b]).unwrap();
        assert_eq!(msg.headline, "FIX ASAP: 2 exploited-in-the-wild CVEs affect what you run");
        assert!(msg.lines[0].tags.contains(&"ransomware campaigns".to_string()));
        assert!(msg.lines[1].detail.as_deref().unwrap().contains("Apply updates"));
    }

    #[test]
    fn the_digest_is_not_urgent_and_says_it_is_only_awareness() {
        let e = KevEntry {
            cve: "CVE-2099-0100".into(),
            vendor: "Acme".into(),
            product: "Widget".into(),
            name: "Widget RCE".into(),
            short_description: "d".into(),
            date_added: Some("2026-12-01".into()),
            due_date: Some("2026-12-22".into()),
            ransomware: false,
            required_action: "x".into(),
        };
        let msg = build_kev_digest(&[e]).unwrap();
        assert!(!msg.urgent);
        assert_eq!(msg.headline, "CISA KEV: 1 new exploited-in-the-wild CVE(s) added");
        assert!(msg.lines[0].title.contains("Acme Widget: Widget RCE") && msg.lines[0].location == "added 2026-12-01");
        assert!(msg.footer.contains("sent separately"));
        assert!(build_kev_digest(&[]).is_none());
    }

    #[test]
    fn kev_text_is_escaped_for_slack_too() {
        let mut m = kev_match("CVE-2099-0001", "<!channel> evil", None, None, false);
        m.info.required_action = Some("<http://evil.example|click>".into());
        let p = slack_payload(&build_kev_match_alert(&[&m]).unwrap()).to_string();
        assert!(!p.contains("<!channel>") && !p.contains("<http://evil"), "{p}");
    }

    #[test]
    fn audit_alerts_are_labelled_as_dependency_audits() {
        let mut r = report();
        r.mode = "audit".into();
        let m = build_scan_alert(&r, &diff(vec![f("pkg", Severity::High, 7.5, false)], vec![], false), Severity::Low).unwrap();
        assert!(m.headline.starts_with("VulnPilot dependency audit:"), "{}", m.headline);
    }
}
