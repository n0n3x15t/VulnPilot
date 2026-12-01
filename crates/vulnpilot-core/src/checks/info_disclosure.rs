//! `info-disclosure`: scan the homepage and the same-host JavaScript it ships for tenant IDs, OAuth
//! redirect URIs, non-random `state` values and API keys. Values are NEVER put in evidence: findings
//! name the kind, the file and the length only. Severity Low/Medium.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use async_trait::async_trait;
use regex::Regex;
use url::Url;

use super::endpoint_of;
use super::exposed_files::script_urls;
use crate::check::{Check, CheckContext};
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::util::shannon_entropy;

pub struct InfoDisclosure;

pub const ID: &str = "info-disclosure";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    AwsAccessKey,
    StripeSecretKey,
    GithubToken,
    SlackToken,
    PrivateKey,
    GoogleApiKey,
    GenericSecretAssignment,
    TenantId,
    OAuthRedirectUri,
    WeakOAuthState,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::AwsAccessKey => "AWS access key id",
            Kind::StripeSecretKey => "Stripe live secret key",
            Kind::GithubToken => "GitHub token",
            Kind::SlackToken => "Slack token",
            Kind::PrivateKey => "private key block",
            Kind::GoogleApiKey => "Google API key",
            Kind::GenericSecretAssignment => "hard-coded API key / secret assignment",
            Kind::TenantId => "Microsoft Entra (Azure AD) tenant ID",
            Kind::OAuthRedirectUri => "OAuth redirect URI",
            Kind::WeakOAuthState => "non-random OAuth state value",
        }
    }
    fn severity(self) -> Severity {
        match self {
            Kind::AwsAccessKey | Kind::StripeSecretKey | Kind::GithubToken | Kind::SlackToken | Kind::PrivateKey => Severity::Medium,
            _ => Severity::Low,
        }
    }
    fn fix(self) -> &'static str {
        match self {
            Kind::AwsAccessKey | Kind::StripeSecretKey | Kind::GithubToken | Kind::SlackToken | Kind::PrivateKey => {
                "Treat this credential as compromised: revoke and rotate it now, remove it from shipped code, and load secrets only on the server side. Review the provider's logs for misuse."
            }
            Kind::GoogleApiKey => "Restrict the key by HTTP referrer and API in the Google Cloud console; if it was meant to be private, rotate it and move it server side.",
            Kind::GenericSecretAssignment => "Confirm whether this is a real secret. If so, rotate it and move it server side; never ship secrets in front-end code.",
            Kind::TenantId => "Tenant IDs are not secret, but they help targeted phishing and enumeration. Make sure the tenant enforces MFA, blocks legacy auth and restricts guest/consent settings.",
            Kind::OAuthRedirectUri => "Register exact redirect URIs only (no wildcards), reject unregistered ones server side, and remove unused redirect URIs.",
            Kind::WeakOAuthState => "Generate `state` as an unguessable per-request random value (at least 128 bits), bind it to the user's session and verify it on the callback.",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Disclosure {
    pub kind: Kind,
    /// Redacted description: kind-specific, never the secret value.
    pub detail: String,
}

static AWS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap());
static STRIPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[rs]k_live_[0-9a-zA-Z]{16,}").unwrap());
static GITHUB: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{36,}").unwrap());
static SLACK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}").unwrap());
static PEM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap());
static GOOGLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bAIza[0-9A-Za-z_\-]{35}\b").unwrap());
static GENERIC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?token|client[_-]?secret)["']?\s*[:=]\s*["']([A-Za-z0-9_\-/+=]{20,})["']"#).unwrap()
});
static TENANT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)login\.microsoftonline\.com/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})").unwrap()
});
static REDIRECT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)redirect_uri=([^&"'\s<>]+)"#).unwrap());
static STATE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"[?&;]state=([^&"'\s<>]+)"#).unwrap());

/// A `state` value that is short, purely numeric, or low-entropy is not a CSRF token.
pub fn weak_state(v: &str) -> bool {
    let v = v.trim();
    if v.len() < 16 {
        return true;
    }
    v.chars().all(|c| c.is_ascii_digit()) || shannon_entropy(v) < 2.5
}

/// Scheme + host + path of a redirect URI: the part that is the disclosure, minus any query secrets.
fn describe_redirect(raw: &str) -> String {
    // Fully percent-decode first (a `%3F` hides a query string), then drop everything after the path.
    let decoded = url::form_urlencoded::parse(format!("u={raw}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    match Url::parse(&decoded) {
        Ok(u) => format!("{}://{}{}", u.scheme(), u.host_str().unwrap_or("?"), u.path()),
        Err(_) => "(unparseable URI)".to_string(),
    }
}

/// Pure scan of text. Returns deduplicated, redacted disclosures.
pub fn scan_text(text: &str) -> Vec<Disclosure> {
    let mut out: BTreeSet<Disclosure> = BTreeSet::new();
    let mut add = |kind: Kind, detail: String| {
        out.insert(Disclosure { kind, detail });
    };
    for m in AWS.find_iter(text) {
        add(Kind::AwsAccessKey, format!("starts with {}, length {}", &m.as_str()[..4], m.as_str().len()));
    }
    for m in STRIPE.find_iter(text) {
        add(Kind::StripeSecretKey, format!("starts with {}, length {}", &m.as_str()[..8], m.as_str().len()));
    }
    for m in GITHUB.find_iter(text) {
        add(Kind::GithubToken, format!("starts with {}, length {}", &m.as_str()[..4], m.as_str().len()));
    }
    for m in SLACK.find_iter(text) {
        add(Kind::SlackToken, format!("starts with {}, length {}", &m.as_str()[..5], m.as_str().len()));
    }
    if PEM.is_match(text) {
        add(Kind::PrivateKey, "PEM private key block present".into());
    }
    for m in GOOGLE.find_iter(text) {
        add(Kind::GoogleApiKey, format!("starts with AIza, length {}", m.as_str().len()));
    }
    for c in GENERIC.captures_iter(text) {
        // Already reported under a more specific kind? Skip the generic duplicate.
        let v = &c[1];
        if AWS.is_match(v) || STRIPE.is_match(v) || GITHUB.is_match(v) || SLACK.is_match(v) || GOOGLE.is_match(v) {
            continue;
        }
        add(Kind::GenericSecretAssignment, format!("a {}-character value is assigned to a key/secret-named field", v.len()));
    }
    for c in TENANT.captures_iter(text) {
        add(Kind::TenantId, format!("tenant {}… (masked)", &c[1][..8]));
    }
    for c in REDIRECT.captures_iter(text) {
        add(Kind::OAuthRedirectUri, format!("redirect_uri points to {}", describe_redirect(&c[1])));
    }
    for c in STATE.captures_iter(text) {
        if weak_state(&c[1]) {
            add(Kind::WeakOAuthState, format!("state value is {} characters and predictable (value not shown)", c[1].len()));
        }
    }
    out.into_iter().collect()
}

#[async_trait]
impl Check for InfoDisclosure {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Passive
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let home = ctx.url("/");
        let page = match ctx.client.get(&home, ID).await {
            Ok(r) => r,
            Err(e) => {
                ctx.warn(ID, format!("GET / failed: {e}"));
                return vec![];
            }
        };
        let html = page.text();
        let mut sources: Vec<(Url, String)> = vec![(home.clone(), html.clone())];
        for s in script_urls(&home, &html) {
            if ctx.client.is_stopped() {
                break;
            }
            match ctx.client.get(&s, ID).await {
                Ok(r) if r.status == 200 => sources.push((s.clone(), r.text())),
                Ok(_) => {}
                Err(e) => ctx.warn(ID, format!("GET {} failed: {e}", s.path())),
            }
        }

        let mut findings = Vec::new();
        for (url, text) in sources {
            for d in scan_text(&text) {
                findings.push(Finding::new(
                    ID,
                    format!("{} exposed in client-side content", capitalize(d.kind.label())),
                    d.kind.severity(),
                    Tier::Passive,
                    ctx.host_name(),
                    format!("{} [{}]", endpoint_of(&url), d.kind.label()),
                    Evidence::new(format!("GET {url}"), format!("{}: {}.", d.kind.label(), d.detail), None),
                    d.kind.fix(),
                ));
            }
        }
        findings
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Built at runtime so no secret-shaped literal sits in the repository.
    fn fake(prefix: &str, tail: &str) -> String {
        format!("{prefix}{tail}")
    }

    #[test]
    fn finds_provider_keys_without_echoing_them() {
        let stripe = fake("sk_live_", "abcdefghijklmnopqrstuvwx");
        let aws = fake("AKIA", "ABCDEFGHIJKLMNOP");
        let text = format!("var a='{stripe}'; var b = \"{aws}\";");
        let d = scan_text(&text);
        let kinds: Vec<Kind> = d.iter().map(|x| x.kind).collect();
        assert!(kinds.contains(&Kind::StripeSecretKey) && kinds.contains(&Kind::AwsAccessKey), "{kinds:?}");
        let joined = format!("{d:?}");
        assert!(!joined.contains(&stripe) && !joined.contains(&aws), "detail leaked a secret: {joined}");
        assert_eq!(d.iter().find(|x| x.kind == Kind::StripeSecretKey).unwrap().kind.severity(), Severity::Medium);
    }

    #[test]
    fn github_slack_pem_and_google() {
        let gh = fake("ghp_", &"a1B2c3D4e5".repeat(4));
        let slack = fake("xoxb-", "1234567890-abcdefghij");
        let google = fake("AIza", &("A1b2C3d4E5".repeat(3) + "A1b2C"));
        let text = format!("{gh} {slack} {google} -----BEGIN RSA PRIVATE KEY-----");
        let kinds: Vec<Kind> = scan_text(&text).iter().map(|d| d.kind).collect();
        for k in [Kind::GithubToken, Kind::SlackToken, Kind::GoogleApiKey, Kind::PrivateKey] {
            assert!(kinds.contains(&k), "missing {k:?} in {kinds:?}");
        }
        assert_eq!(Kind::GoogleApiKey.severity(), Severity::Low);
    }

    #[test]
    fn generic_assignment_requires_a_long_quoted_value() {
        assert!(scan_text(r#"const apiKey = "abcdef0123456789abcdef";"#).iter().any(|d| d.kind == Kind::GenericSecretAssignment));
        assert!(scan_text(r#"const apiKey = "short";"#).is_empty());
        assert!(scan_text("apiKey = getKeyFromServer()").is_empty());
    }

    #[test]
    fn generic_does_not_double_report_a_specific_key() {
        let t = format!(r#"secret_key = "{}""#, fake("sk_live_", "abcdefghijklmnopqrstuvwx"));
        let kinds: Vec<Kind> = scan_text(&t).iter().map(|d| d.kind).collect();
        assert!(!kinds.contains(&Kind::GenericSecretAssignment), "{kinds:?}");
    }

    #[test]
    fn tenant_id_is_masked() {
        let t = "https://login.microsoftonline.com/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/oauth2/v2.0/authorize";
        let d = scan_text(t);
        assert_eq!(d[0].kind, Kind::TenantId);
        assert!(!d[0].detail.contains("4b5a") && d[0].detail.contains("0f1e2d3c"));
    }

    #[test]
    fn redirect_uri_drops_query_and_decodes() {
        let d = scan_text(r#"href="/auth?client_id=1&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb%3Fx%3Dsecret&state=1""#);
        let r = d.iter().find(|x| x.kind == Kind::OAuthRedirectUri).unwrap();
        assert!(r.detail.contains("https://app.example.com/cb") && !r.detail.contains("secret"), "{}", r.detail);
    }

    #[test]
    fn state_randomness() {
        assert!(weak_state("1234"));
        assert!(weak_state("loginpage"));
        assert!(weak_state("1234567890123456789"));
        assert!(weak_state("aaaaaaaaaaaaaaaaaaaa"));
        assert!(!weak_state("n7Qx2kLp9vTz4WcYb8RmHs3d"));
        assert!(scan_text("https://idp.example/authorize?state=abc&x=1").iter().any(|d| d.kind == Kind::WeakOAuthState));
        assert!(!scan_text("https://idp.example/authorize?state=n7Qx2kLp9vTz4WcYb8RmHs3d").iter().any(|d| d.kind == Kind::WeakOAuthState));
    }

    #[test]
    fn plain_content_has_no_disclosures() {
        assert!(scan_text("<html><body>Hello <script>console.log('hi')</script></body></html>").is_empty());
    }
}
