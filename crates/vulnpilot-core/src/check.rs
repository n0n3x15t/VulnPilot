//! The `Check` trait, the context checks run with, and the registry.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use url::Url;

use crate::client::{ActiveCap, ScopedClient};
use crate::dns::ScopedDns;
use crate::model::{Finding, Tier};
use crate::scope::HostEntry;
use crate::threat::ThreatData;

/// Everything a check gets. Note: the only HTTP access is `client` (a `ScopedClient`).
pub struct CheckContext {
    pub client: ScopedClient,
    pub host: HostEntry,
    /// Present only when `--active` was passed (and the scanner already verified `host.active_ok`).
    pub active: Option<ActiveCap>,
    /// Scope-guarded DNS, when a resolver is configured.
    pub dns: Option<ScopedDns>,
    /// Local CVE / KEV / EPSS data.
    pub threat: Arc<ThreatData>,
    errors: Mutex<Vec<String>>,
    failed: Mutex<std::collections::BTreeSet<String>>,
    /// Facts checks noticed about the site ("login", "api", "wordpress", ...). Feed the manual-review checklist.
    signals: Mutex<std::collections::BTreeSet<String>>,
    /// Login page discovery is shared: one search serves every check that needs it.
    pub login: tokio::sync::OnceCell<Option<crate::checks::common::LoginPage>>,
}

impl CheckContext {
    pub fn new(client: ScopedClient, host: HostEntry, active: Option<ActiveCap>) -> Self {
        CheckContext {
            client,
            host,
            active,
            dns: None,
            threat: Arc::new(ThreatData::seed()),
            errors: Mutex::new(Vec::new()),
            failed: Mutex::new(std::collections::BTreeSet::new()),
            signals: Mutex::new(std::collections::BTreeSet::new()),
            login: tokio::sync::OnceCell::new(),
        }
    }

    pub fn signal(&self, name: &str) {
        if let Ok(mut s) = self.signals.lock() {
            s.insert(name.to_string());
        }
    }

    pub fn signals(&self) -> std::collections::BTreeSet<String> {
        self.signals.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn with_dns(mut self, dns: Option<ScopedDns>) -> Self {
        self.dns = dns;
        self
    }

    pub fn with_threat(mut self, threat: Arc<ThreatData>) -> Self {
        self.threat = threat;
        self
    }

    pub fn base(&self) -> Url {
        self.host.base_url()
    }

    /// Resolve `path_and_query` against the host's base URL (always lands on this host).
    pub fn url(&self, path_and_query: &str) -> Url {
        self.base().join(path_and_query).expect("check paths are valid")
    }

    /// Record a non-fatal problem so reports can say "this check could not complete".
    pub fn warn(&self, check_id: &str, msg: impl std::fmt::Display) {
        tracing::warn!(check = check_id, host = %self.host.host, "{msg}");
        if let Ok(mut e) = self.errors.lock() {
            e.push(format!("{check_id}: {msg}"));
        }
        // A check that hit a problem did not fully run: its absent findings must not count as "fixed".
        if let Ok(mut f) = self.failed.lock() {
            f.insert(check_id.to_string());
        }
    }

    pub fn check_failed(&self, check_id: &str) -> bool {
        self.failed.lock().map(|f| f.contains(check_id)).unwrap_or(true)
    }

    pub fn take_errors(&self) -> Vec<String> {
        self.errors.lock().map(|mut e| std::mem::take(&mut *e)).unwrap_or_default()
    }

    pub fn host_name(&self) -> &str {
        &self.host.host
    }
}

#[async_trait]
pub trait Check: Send + Sync {
    fn id(&self) -> &'static str;
    fn tier(&self) -> Tier;
    async fn run(&self, ctx: &CheckContext) -> Vec<Finding>;
}

/// All checks, in run order.
pub fn default_registry() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(crate::checks::security_headers::SecurityHeaders),
        Box::new(crate::checks::cors::CorsWildcardCredentials),
        Box::new(crate::checks::exposed_files::ExposedFiles),
        Box::new(crate::checks::cookie_flags::CookieFlags),
        Box::new(crate::checks::software_fingerprint::SoftwareFingerprint),
        Box::new(crate::checks::wp_user_enum::WpUserEnum),
        Box::new(crate::checks::email_dns::EmailDns),
        Box::new(crate::checks::origin_exposure::OriginExposure),
        Box::new(crate::checks::info_disclosure::InfoDisclosure),
        Box::new(crate::checks::surface_map::SurfaceMap),
        // active tier: only run with --active AND the host's `active_ok: true`
        Box::new(crate::checks::api_auth_missing::ApiAuthMissing),
        Box::new(crate::checks::verbose_errors::VerboseErrors),
        Box::new(crate::checks::auth_rate_limit::AuthRateLimit),
        Box::new(crate::checks::default_cred_advisory::DefaultCredAdvisory),
    ]
}
