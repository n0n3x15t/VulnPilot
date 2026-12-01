//! The `Check` trait, the context checks run with, and the registry.

use std::sync::Mutex;

use async_trait::async_trait;
use url::Url;

use crate::client::{ActiveCap, ScopedClient};
use crate::model::{Finding, Tier};
use crate::scope::HostEntry;

/// Everything a check gets. Note: the only HTTP access is `client` (a `ScopedClient`).
pub struct CheckContext {
    pub client: ScopedClient,
    pub host: HostEntry,
    /// Present only when `--active` was passed (and the scanner already verified `host.active_ok`).
    pub active: Option<ActiveCap>,
    errors: Mutex<Vec<String>>,
}

impl CheckContext {
    pub fn new(client: ScopedClient, host: HostEntry, active: Option<ActiveCap>) -> Self {
        CheckContext { client, host, active, errors: Mutex::new(Vec::new()) }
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
    ]
}
