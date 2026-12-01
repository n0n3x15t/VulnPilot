//! Report rendering: HTML (askama, auto-escaped), Markdown and JSON. Scan output mirrors what
//! remote sites return, so it is untrusted: HTML escaping is automatic and Markdown is escaped by hand.

use askama::Template;
use time::macros::format_description;
use time::OffsetDateTime;

use crate::model::{Finding, Severity, Tier};
use crate::report::ScanReport;

pub struct CountView {
    pub label: &'static str,
    pub class: &'static str,
    pub n: usize,
}

pub struct SkippedView {
    pub host: String,
    pub reason: String,
}

pub struct HostErrorView {
    pub host: String,
    pub error: String,
}

pub struct ReviewItemView {
    pub area: String,
    pub why: String,
    pub how: String,
}

pub struct ChecklistView {
    pub host: String,
    pub items: Vec<ReviewItemView>,
}

pub struct HostNoteView {
    pub host: String,
    pub note: String,
}

pub struct FindingView {
    pub id: String,
    pub sev_label: &'static str,
    pub sev_class: &'static str,
    pub title: String,
    pub host: String,
    pub endpoint: String,
    pub location: String,
    pub check_id: String,
    pub tier: &'static str,
    pub score: String,
    pub kev: bool,
    pub cve: Option<String>,
    pub request: String,
    pub note: String,
    pub snippet: Option<String>,
    pub remediation: String,
    pub first_seen: String,
}

#[derive(Template)]
#[template(path = "report.html")]
pub struct HtmlReport {
    pub title: &'static str,
    pub scanned_label: &'static str,
    pub limits: &'static str,
    pub version: &'static str,
    pub started: String,
    pub finished: String,
    pub mode: String,
    pub hosts: Vec<String>,
    pub total: usize,
    pub kev_count: usize,
    pub scoring_note: Option<String>,
    pub counts: Vec<CountView>,
    pub skipped: Vec<SkippedView>,
    pub host_errors: Vec<HostErrorView>,
    pub host_notes: Vec<HostNoteView>,
    pub checklists: Vec<ChecklistView>,
    pub findings: Vec<FindingView>,
}

const SCAN_LIMITS: &str = "Automated scanning finds broad, known and pattern-detectable problems. It does not reliably find business-logic flaws such as privilege escalation by self-registration, mass assignment or broken object-level access control; those need manual testing. Secret values found during scanning are never reproduced here.";
const AUDIT_LIMITS: &str = "This audit reports what your lockfiles and manifests say you depend on, matched against public advisory databases (OSV). It cannot tell whether your code actually reaches a vulnerable function, it does not see packages that are vendored or installed outside these files, and advisory data can lag disclosure. Where only a manifest exists, versions are ranges and the lowest allowed version was checked.";

fn is_audit(r: &ScanReport) -> bool {
    r.mode == "audit"
}

fn fmt_time(t: OffsetDateTime) -> String {
    t.format(format_description!("[year]-[month]-[day] [hour]:[minute] UTC")).unwrap_or_else(|_| "?".into())
}

fn sev_class(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

fn view(rank: usize, f: &Finding) -> FindingView {
    FindingView {
        id: format!("VP-{:03}", rank + 1),
        sev_label: f.severity.label(),
        sev_class: sev_class(f.severity),
        title: f.title.clone(),
        host: f.host.clone(),
        endpoint: f.endpoint.clone(),
        location: f.location(),
        check_id: f.check_id.clone(),
        tier: if f.tier == Tier::Active { "active" } else { "passive" },
        score: format!("{:.1}", f.score),
        kev: f.kev,
        cve: f.cve.clone(),
        request: f.evidence.request.clone(),
        note: f.evidence.note.clone(),
        snippet: f.evidence.snippet.clone(),
        remediation: f.remediation.clone(),
        first_seen: fmt_time(f.first_seen),
    }
}

impl HtmlReport {
    pub fn from_report(r: &ScanReport) -> HtmlReport {
        let ranked = r.ranked();
        let counts = [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info]
            .into_iter()
            .map(|s| CountView { label: s.label(), class: sev_class(s), n: r.count(s) })
            .collect();
        HtmlReport {
            title: if is_audit(r) { "Dependency Audit" } else { "External Vulnerability Assessment" },
            scanned_label: if is_audit(r) { "Projects audited" } else { "Hosts scanned" },
            limits: if is_audit(r) { AUDIT_LIMITS } else { SCAN_LIMITS },
            version: env!("CARGO_PKG_VERSION"),
            started: fmt_time(r.started_at),
            finished: fmt_time(r.finished_at),
            mode: r.mode.clone(),
            hosts: r.hosts.iter().map(|h| h.host.clone()).collect(),
            total: ranked.len(),
            kev_count: ranked.iter().filter(|f| f.kev).count(),
            scoring_note: r.scoring_note.clone(),
            counts,
            skipped: r.skipped.iter().map(|s| SkippedView { host: s.host.clone(), reason: s.reason.clone() }).collect(),
            host_errors: r
                .hosts
                .iter()
                .flat_map(|h| h.errors.iter().map(move |e| HostErrorView { host: h.host.clone(), error: e.clone() }))
                .collect(),
            host_notes: r
                .hosts
                .iter()
                .flat_map(|h| h.notes.iter().map(move |n| HostNoteView { host: h.host.clone(), note: n.clone() }))
                .collect(),
            checklists: r
                .hosts
                .iter()
                .filter(|h| !h.manual_review.is_empty())
                .map(|h| ChecklistView {
                    host: h.host.clone(),
                    items: h.manual_review.iter().map(|i| ReviewItemView { area: i.area.clone(), why: i.why.clone(), how: i.how.clone() }).collect(),
                })
                .collect(),
            findings: ranked.iter().enumerate().map(|(i, f)| view(i, f)).collect(),
        }
    }
}

pub fn to_html(r: &ScanReport) -> anyhow::Result<String> {
    Ok(HtmlReport::from_report(r).render()?)
}

/// Escape text for inline Markdown. Untrusted input must not become markup or links.
pub fn md_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '#' | '!' | '(' | ')' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// A fenced code block that cannot be closed early by backticks inside `body`.
fn fenced(body: &str) -> String {
    let longest = body
        .split(|c| c != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat((longest + 1).max(3));
    format!("{fence}\n{body}\n{fence}\n")
}

pub fn to_markdown(r: &ScanReport) -> String {
    let ranked = r.ranked();
    let mut o = String::new();
    o.push_str(&format!("# {}\n\n", if is_audit(r) { "Dependency Audit" } else { "External Vulnerability Assessment" }));
    o.push_str(&format!(
        "VulnPilot {} · {} · started {} · finished {}\n\n",
        env!("CARGO_PKG_VERSION"),
        md_escape(&r.mode),
        fmt_time(r.started_at),
        fmt_time(r.finished_at)
    ));
    let hosts: Vec<String> = r.hosts.iter().map(|h| format!("`{}`", h.host.replace('`', ""))).collect();
    o.push_str(&format!(
        "**{}:** {}\n\n",
        if is_audit(r) { "Projects audited" } else { "Hosts scanned" },
        if hosts.is_empty() { "none".into() } else { hosts.join(", ") }
    ));

    let kev = ranked.iter().filter(|f| f.kev).count();
    if kev > 0 {
        o.push_str(&format!("> **{kev} finding(s) involve vulnerabilities exploited in the wild (CISA KEV). Fix these first.**\n\n"));
    }
    if let Some(n) = &r.scoring_note {
        o.push_str(&format!("> {}\n\n", md_escape(n)));
    }
    for s in &r.skipped {
        o.push_str(&format!("> **Not scanned:** `{}`: {}\n\n", s.host.replace('`', ""), md_escape(&s.reason)));
    }
    for h in &r.hosts {
        for e in &h.errors {
            o.push_str(&format!("> **Incomplete:** `{}`: {}\n\n", h.host.replace('`', ""), md_escape(e)));
        }
    }

    for h in &r.hosts {
        for n in &h.notes {
            o.push_str(&format!("> **Note:** `{}`: {}\n\n", h.host.replace('`', ""), md_escape(n)));
        }
    }

    o.push_str("## Summary\n\n| Critical | High | Medium | Low | Info |\n|---|---|---|---|---|\n");
    o.push_str(&format!(
        "| {} | {} | {} | {} | {} |\n\n",
        r.count(Severity::Critical),
        r.count(Severity::High),
        r.count(Severity::Medium),
        r.count(Severity::Low),
        r.count(Severity::Info)
    ));

    o.push_str("## Findings index (fix first)\n\n");
    if ranked.is_empty() {
        o.push_str("No findings.\n\n");
        push_checklist_md(&mut o, r);
        return o;
    }
    o.push_str("| ID | Severity | Score | Finding | Endpoint |\n|---|---|---|---|---|\n");
    for (i, f) in ranked.iter().enumerate() {
        o.push_str(&format!(
            "| VP-{:03} | {}{} | {:.1} | {} | {} |\n",
            i + 1,
            f.severity.label(),
            if f.kev { " · KEV" } else { "" },
            f.score,
            md_escape(&f.title),
            md_escape(&f.location())
        ));
    }
    o.push_str("\n## Finding details\n\n");
    for (i, f) in ranked.iter().enumerate() {
        o.push_str(&format!("### VP-{:03} · {}\n\n", i + 1, md_escape(&f.title)));
        if f.kev {
            o.push_str("**FIX ASAP: exploited in the wild**\n\n");
        }
        o.push_str(&format!(
            "- **Severity:** {} (score {:.1})\n- **Host:** `{}`\n- **Endpoint:** `{}`\n- **Check:** `{}`\n",
            f.severity.label(),
            f.score,
            f.host.replace('`', ""),
            f.endpoint.replace('`', ""),
            f.check_id.replace('`', "")
        ));
        if let Some(c) = &f.cve {
            o.push_str(&format!("- **CVE:** `{}`\n", c.replace('`', "")));
        }
        o.push_str("\n**Evidence**\n\n");
        o.push_str(&fenced(&f.evidence.request));
        o.push_str(&format!("\n{}\n\n", md_escape(&f.evidence.note)));
        if let Some(s) = &f.evidence.snippet {
            o.push_str(&fenced(s));
            o.push('\n');
        }
        o.push_str(&format!("**Recommended fix.** {}\n\n", md_escape(&f.remediation)));
    }
    push_checklist_md(&mut o, r);
    o
}

fn push_checklist_md(o: &mut String, r: &ScanReport) {
    let any = r.hosts.iter().any(|h| !h.manual_review.is_empty());
    if !any {
        return;
    }
    o.push_str("## Manual review checklist\n\nThese are the flaws an automated scan cannot reliably find. Each host's list is tailored to what the scan noticed about it.\n\n");
    for h in r.hosts.iter().filter(|h| !h.manual_review.is_empty()) {
        o.push_str(&format!("### `{}`\n\n", h.host.replace('`', "")));
        for (i, it) in h.manual_review.iter().enumerate() {
            o.push_str(&format!("{}. **{}**: {} *To check:* {}\n", i + 1, md_escape(&it.area), md_escape(&it.why), md_escape(&it.how)));
        }
        o.push('\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Evidence;
    use crate::scanner::HostResult;

    fn finding(title: &str, sev: Severity, score: f32, kev: bool) -> Finding {
        let mut f = Finding::new("chk", title, sev, Tier::Passive, "h.test", "/p", Evidence::new("GET http://h.test/p", "note", Some("line")), "do the fix");
        f.score = score;
        f.kev = kev;
        if kev {
            f.cve = Some("CVE-2021-41773".into());
        }
        f
    }

    fn report(findings: Vec<Finding>) -> ScanReport {
        let host = HostResult { host: "h.test".into(), reachable: true, skipped_checks: vec![], errors: vec![], checks_completed: vec![], notes: vec![], manual_review: vec![], findings };
        ScanReport::new("passive", OffsetDateTime::now_utc(), vec![host], vec![])
    }

    #[test]
    fn html_escapes_untrusted_text() {
        let evil = "<script>alert(1)</script><img src=x onerror=alert(1)>";
        let r = report(vec![finding(evil, Severity::High, 7.5, false)]);
        let html = to_html(&r).unwrap();
        assert!(!html.contains("<script>alert(1)"), "unescaped script tag leaked into HTML");
        assert!(!html.contains("<img src=x"), "unescaped img tag leaked");
        // askama escapes with numeric entities (`&#60;`); accept the named form too
        assert!(html.contains("&#60;script&#62;") || html.contains("&lt;script&gt;"), "tag was not entity-escaped");
    }

    #[test]
    fn html_has_summary_index_and_details_in_ranked_order() {
        let r = report(vec![
            finding("low thing", Severity::Low, 2.0, false),
            finding("kev thing", Severity::Medium, 1.0, true),
            finding("high thing", Severity::High, 7.5, false),
        ]);
        let html = to_html(&r).unwrap();
        let (k, h, l) = (html.find("kev thing").unwrap(), html.find("high thing").unwrap(), html.find("low thing").unwrap());
        assert!(k < h && h < l, "KEV first, then score order");
        assert!(html.contains("VP-001") && html.contains("VP-003"));
        assert!(html.contains("exploited in the wild"));
        assert!(html.contains("Recommended fix"));
        assert!(html.contains("Limits of this report"));
    }

    #[test]
    fn empty_report_renders() {
        let html = to_html(&report(vec![])).unwrap();
        assert!(html.contains("No findings."));
        let md = to_markdown(&report(vec![]));
        assert!(md.contains("No findings."));
    }

    #[test]
    fn markdown_escapes_markup_and_tables() {
        let r = report(vec![finding("a | b [x](http://evil) `code` <b>", Severity::Medium, 5.0, false)]);
        let md = to_markdown(&r);
        assert!(!md.contains("[x](http://evil)"), "{md}");
        assert!(md.contains("\\|") && md.contains("\\[x\\]"));
        assert!(!md.contains("<b>"));
    }

    #[test]
    fn markdown_fence_cannot_be_closed_by_evidence() {
        let mut f = finding("t", Severity::Low, 1.0, false);
        f.evidence.snippet = Some("```\n# injected heading".into());
        let md = to_markdown(&report(vec![f]));
        assert!(md.contains("````\n```\n# injected heading\n````"), "{md}");
    }

    #[test]
    fn markdown_lists_kev_banner() {
        let md = to_markdown(&report(vec![finding("t", Severity::High, 9.0, true)]));
        assert!(md.contains("exploited in the wild"));
        assert!(md.contains("| VP-001 | High · KEV |"));
    }
}
