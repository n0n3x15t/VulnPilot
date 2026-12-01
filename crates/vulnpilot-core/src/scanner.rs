//! Runs the registry against hosts. Passive checks always; active checks only with the flag AND the host's opt-in.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::check::{default_registry, Check, CheckContext};
use crate::client::ScopedClient;
use crate::model::{Finding, Tier};
use crate::scope::HostEntry;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostResult {
    pub host: String,
    pub reachable: bool,
    /// Checks that were skipped on purpose (e.g. active tier without opt-in).
    pub skipped_checks: Vec<String>,
    /// Non-fatal problems: a check that could not complete is NOT the same as "no findings".
    pub errors: Vec<String>,
    pub findings: Vec<Finding>,
}

pub struct Scanner {
    client: ScopedClient,
    registry: Vec<Box<dyn Check>>,
    active: bool,
}

impl Scanner {
    pub fn new(client: ScopedClient, active: bool) -> Self {
        Scanner { client, registry: default_registry(), active }
    }

    pub fn with_registry(client: ScopedClient, active: bool, registry: Vec<Box<dyn Check>>) -> Self {
        Scanner { client, registry, active }
    }

    pub async fn scan_host(&self, host: &HostEntry) -> HostResult {
        let mut result = HostResult {
            host: host.host.clone(),
            reachable: true,
            skipped_checks: vec![],
            errors: vec![],
            findings: vec![],
        };

        // Preflight so an unreachable host is reported as unreachable, not as "clean".
        if let Err(e) = self.client.get(&host.base_url(), "preflight").await {
            result.reachable = false;
            result.errors.push(format!("preflight: {e}"));
            return result;
        }

        let active_here = self.active && host.active_ok;
        let cap = if active_here { self.client.active_cap() } else { None };
        let ctx = CheckContext::new(self.client.clone(), host.clone(), cap);

        for check in &self.registry {
            if self.client.is_stopped() {
                result.errors.push("scan stopped before all checks ran".into());
                break;
            }
            if check.tier() == Tier::Active && !active_here {
                result.skipped_checks.push(format!(
                    "{} (active: needs --active and active_ok: true)",
                    check.id()
                ));
                continue;
            }
            tracing::info!(check = check.id(), host = %host.host, "running check");
            result.findings.extend(check.run(&ctx).await);
        }
        result.errors.extend(ctx.take_errors());
        result
    }
}

/// Convenience used by the CLI: a shared stop flag you can flip from a Ctrl-C handler.
pub fn new_stop_flag() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

pub fn request_stop(flag: &AtomicBool) {
    flag.store(true, Ordering::Relaxed);
}

pub fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}
