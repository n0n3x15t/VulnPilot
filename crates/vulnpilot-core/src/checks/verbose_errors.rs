//! `verbose-errors` (active tier): send input a well-behaved app should reject quietly (a malformed query
//! value) and look for what it says back: stack traces, database error text, environment dumps, secrets.
//! GET only, plus at most one deliberately MALFORMED POST to a contact-style form (never to auth/admin paths,
//! which the client refuses anyway). That POST carries junk that fails validation, not a valid submission, so no
//! real message is created. Evidence is redacted; secrets show as `NAME present (len N)`.

use std::sync::LazyLock;

use async_trait::async_trait;
use regex::Regex;

use super::endpoint_of;
use crate::check::{Check, CheckContext};
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::redact;

pub struct VerboseErrors;

pub const ID: &str = "verbose-errors";

const GET_PROBES: &[&str] = &["/?id=%27", "/search?q=%27%22%5C", "/?page=-1&limit=9999999999999999999", "/api/?id=%27", "/?vulnpilot=%ff%fe"];
const CONTACT_PATHS: &[&str] = &["/", "/contact", "/contact-us", "/feedback"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub label: &'static str,
    pub severity: Severity,
}

struct Sig {
    label: &'static str,
    severity: Severity,
    re: Regex,
}

static SIGS: LazyLock<Vec<Sig>> = LazyLock::new(|| {
    let s = |label, severity, re: &str| Sig { label, severity, re: Regex::new(re).unwrap() };
    vec![
        s("Python stack trace", Severity::Medium, r"Traceback \(most recent call last\)"),
        s("Java stack trace", Severity::Medium, r"(?m)^\s+at [\w.$<>]+\([\w$]+\.java:\d+\)|java\.lang\.\w+(?:Exception|Error)"),
        s("PHP error with file path", Severity::Medium, r"(?i)(?:Fatal error|Warning|Notice|Parse error|Uncaught \w+):.{0,200}? on line \d+|Stack trace:\s*#0"),
        s(".NET stack trace", Severity::Medium, r"at [\w.<>]+\([^)\n]*\) in [^\n]+:line \d+|System\.\w+Exception"),
        s("Node.js stack trace", Severity::Medium, r"at .+ \((?:/|[A-Za-z]:\\)[^)\n]+\.js:\d+:\d+\)"),
        s("Ruby stack trace", Severity::Medium, r"from [^\n]+\.rb:\d+:in `"),
        s("Go panic", Severity::Medium, r"goroutine \d+ \[running\]"),
        s("Database error text", Severity::High, r"SQLSTATE\[|psycopg2\.|\bORA-\d{5}\b|You have an error in your SQL syntax|SQLite3::|syntax error at or near|unterminated quoted string|MySQLSyntaxErrorException|PG::\w+Error|\bpq: "),
        s("Django debug page", Severity::High, r"You're seeing this error because you have DEBUG = True"),
        s("Werkzeug interactive debugger", Severity::High, r"Werkzeug Debugger|The debugger caught an exception"),
        s("Framework error page with trace", Severity::Medium, r"Whitelabel Error Page|Whoops, looks like something went wrong|Server Error in '/' Application"),
    ]
});

/// Signatures found in `body`. Pure.
pub fn analyze(body: &str) -> Vec<Hit> {
    let mut hits: Vec<Hit> = SIGS.iter().filter(|s| s.re.is_match(body)).map(|s| Hit { label: s.label, severity: s.severity }).collect();
    let secrets = redact::secret_summary(body);
    if !secrets.is_empty() {
        hits.push(Hit { label: "Secret or environment values in the error output", severity: Severity::High });
    }
    hits
}

/// Actions of POST forms that look like contact/feedback forms. Pure.
pub fn find_contact_forms(html: &str) -> Vec<String> {
    static FORM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)<form\b([^>]*)>"#).unwrap());
    static ATTR_ACTION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\baction\s*=\s*["']?([^"'\s>]*)"#).unwrap());
    static ATTR_METHOD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\bmethod\s*=\s*["']?post"#).unwrap());
    static WANT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)contact|feedback|enquir|inquir|message|support|subscribe|newsletter").unwrap());
    static AVOID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)login|signin|sign-in|auth|admin|password|register|signup|account|checkout|payment|token").unwrap());
    let mut out = Vec::new();
    for c in FORM.captures_iter(html) {
        let attrs = &c[1];
        if !ATTR_METHOD.is_match(attrs) {
            continue;
        }
        let Some(a) = ATTR_ACTION.captures(attrs) else { continue };
        let action = a[1].to_string();
        if !action.is_empty() && WANT.is_match(&action) && !AVOID.is_match(&action) && !out.contains(&action) {
            out.push(action);
        }
    }
    out
}

fn worst(hits: &[Hit]) -> Severity {
    hits.iter().map(|h| h.severity).max().unwrap_or(Severity::Medium)
}

#[async_trait]
impl Check for VerboseErrors {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Active
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        // baseline: a page that ALWAYS shows a stack trace (docs, a blog post about one) is not a disclosure
        let baseline: Vec<&'static str> = match ctx.client.get(&ctx.url("/"), ID).await {
            Ok(r) => analyze(&r.text()).iter().map(|h| h.label).collect(),
            Err(_) => vec![],
        };

        for probe in GET_PROBES {
            if ctx.client.is_stopped() {
                break;
            }
            let url = ctx.url(probe);
            let r = match ctx.client.get(&url, ID).await {
                Ok(r) => r,
                Err(e) => {
                    ctx.warn(ID, format!("GET {probe} failed: {e}"));
                    continue;
                }
            };
            let body = r.text();
            let hits: Vec<Hit> = analyze(&body).into_iter().filter(|h| !baseline.contains(&h.label)).collect();
            if hits.is_empty() {
                continue;
            }
            findings.push(finding(ctx, &url, &format!("GET {url}"), &r.status.to_string(), &hits, &body, "a malformed query value"));
        }

        // the one POST: junk that fails validation, to a contact-style form, only with the capability
        if let Some(cap) = &ctx.active {
            let mut action: Option<url::Url> = None;
            'search: for p in CONTACT_PATHS {
                if let Ok(r) = ctx.client.get(&ctx.url(p), ID).await {
                    if r.status != 200 {
                        continue;
                    }
                    for a in find_contact_forms(&r.text()) {
                        if let Ok(u) = r.url.join(&a) {
                            if ctx.client.in_scope(&u) {
                                action = Some(u);
                                break 'search;
                            }
                        }
                    }
                }
            }
            if let Some(u) = action {
                // invalid percent-encoding: nothing a form handler accepts as a real submission
                let junk = b"vulnpilot-probe=%ZZ%".to_vec();
                match ctx.client.send(reqwest::Method::POST, &u, ID, &[("content-type", "application/x-www-form-urlencoded")], Some(junk), Some(cap)).await {
                    Ok(r) => {
                        let body = r.text();
                        let hits = analyze(&body);
                        if !hits.is_empty() {
                            findings.push(finding(ctx, &u, &format!("POST {u} (deliberately malformed body)"), &r.status.to_string(), &hits, &body, "a deliberately malformed POST to a contact form"));
                        }
                    }
                    // refused by policy (e.g. a sensitive-looking path): the safe outcome, nothing to report
                    Err(e) => tracing::debug!("contact-form probe not sent: {e}"),
                }
            }
        }
        findings
    }
}

fn finding(ctx: &CheckContext, url: &url::Url, request: &str, status: &str, hits: &[Hit], body: &str, trigger: &str) -> Finding {
    let sev = worst(hits);
    let labels: Vec<&str> = hits.iter().map(|h| h.label).collect();
    let mut note = format!("HTTP {status} in response to {trigger}. The response discloses: {}.", labels.join("; "));
    let secrets = redact::secret_summary(body);
    if !secrets.is_empty() {
        note.push_str(&format!(" Secrets present: {}.", secrets.join("; ")));
    }
    Finding::new(
        ID,
        "Verbose error output discloses internals",
        sev,
        Tier::Active,
        ctx.host_name(),
        endpoint_of(url),
        Evidence::new(request, note, Some(body)),
        "Turn off debug/verbose error output in production (DEBUG=False, display_errors=Off, custom error pages), log details server-side only, \
         and return a generic message with a correlation id. Rotate any secret that appeared in output.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(body: &str) -> Vec<&'static str> {
        analyze(body).iter().map(|h| h.label).collect()
    }

    #[test]
    fn recognises_stack_traces_across_languages() {
        assert_eq!(labels("Traceback (most recent call last):\n  File \"/app/x.py\", line 3"), vec!["Python stack trace"]);
        assert!(labels("java.lang.NullPointerException\n\tat com.acme.Foo.bar(Foo.java:42)").contains(&"Java stack trace"));
        assert!(labels("PHP Warning:  Undefined variable $x in /var/www/html/index.php on line 3").contains(&"PHP error with file path"));
        assert!(labels("Unhandled Exception: System.NullReferenceException at Acme.Foo() in C:\\src\\Foo.cs:line 9").contains(&".NET stack trace"));
        assert!(labels("Error: boom\n    at handler (/srv/app/server.js:10:5)").contains(&"Node.js stack trace"));
        assert!(labels("goroutine 1 [running]:\nmain.main()").contains(&"Go panic"));
    }

    #[test]
    fn database_errors_and_debug_pages_are_high() {
        let h = analyze("psycopg2.errors.SyntaxError: unterminated quoted string");
        assert!(h.iter().any(|x| x.label == "Database error text" && x.severity == Severity::High));
        assert_eq!(worst(&analyze("The debugger caught an exception in your WSGI application")), Severity::High);
        assert_eq!(worst(&analyze("Traceback (most recent call last)")), Severity::Medium);
    }

    #[test]
    fn secrets_in_output_are_a_high_hit() {
        let h = analyze("Environment:\nDATABASE_URL=postgres://u:p@db/prod\nDB_PASSWORD=hunter2hunter2\n");
        assert!(h.iter().any(|x| x.label.starts_with("Secret") && x.severity == Severity::High));
    }

    #[test]
    fn ordinary_pages_and_plain_404s_are_clean() {
        assert!(analyze("<html><body><h1>Not Found</h1><p>The page could not be found.</p></body></html>").is_empty());
        assert!(analyze("no results").is_empty());
    }

    #[test]
    fn only_contact_style_post_forms_are_found_and_auth_forms_are_avoided() {
        let html = r#"
          <form method="post" action="/contact/send"><input name=a></form>
          <form method=POST action='/login'><input name=u><input type=password></form>
          <form method="get" action="/contact/search"></form>
          <form method="post" action="/admin/contact"></form>
          <form method="post" action="/newsletter/subscribe"></form>
          <form method="post" action="/account/feedback"></form>
          <form method="post"><input></form>"#;
        assert_eq!(find_contact_forms(html), vec!["/contact/send", "/newsletter/subscribe"]);
    }
}
