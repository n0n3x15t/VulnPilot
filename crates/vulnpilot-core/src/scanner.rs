//! Runs the registry against hosts. Passive checks always; active checks only with the flag AND the host's opt-in.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::check::{default_registry, Check, CheckContext};
use crate::client::ScopedClient;
use crate::dns::{Dns, ScopedDns};
use crate::model::{Finding, Tier};
use crate::scope::HostEntry;
use crate::threat::ThreatData;

/// What a running scan reports as it goes (the desktop app turns these into its live progress view).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScanEvent {
    Started { hosts: Vec<String>, active: bool },
    Skipped { host: String, reason: String },
    HostStarted { host: String },
    CheckStarted { host: String, check: String },
    CheckFinished { host: String, check: String, findings: usize },
    HostFinished { host: String, reachable: bool, findings: usize },
    NucleiStarted { tier: String, targets: usize },
    NucleiFinished { tier: String, findings: usize, requests: usize, blocked: usize, completed: bool },
    NucleiSkipped { reason: String },
    Saved { scan_id: i64 },
    Finished { findings: usize, critical: usize, high: usize, stopped: bool },
    /// One request attempt (the same facts as its audit-log line).
    Request { method: String, host: String, path: String, check: String, outcome: String },
}

pub type Progress = Arc<dyn Fn(ScanEvent) + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostResult {
    pub host: String,
    pub reachable: bool,
    /// Checks that were skipped on purpose (e.g. active tier without opt-in).
    pub skipped_checks: Vec<String>,
    /// Non-fatal problems: a check that could not complete is NOT the same as "no findings".
    pub errors: Vec<String>,
    /// Checks that ran to completion without a problem. Only these can prove a finding is gone.
    #[serde(default)]
    pub checks_completed: Vec<String>,
    /// Informational caveats that are not failures (e.g. "versions are ranges: no lockfile").
    #[serde(default)]
    pub notes: Vec<String>,
    /// Where a human should look: the flaws no scanner reliably finds (see [`crate::checklist`]).
    #[serde(default)]
    pub manual_review: Vec<crate::checklist::ReviewItem>,
    pub findings: Vec<Finding>,
}

pub struct Scanner {
    client: ScopedClient,
    registry: Vec<Box<dyn Check>>,
    active: bool,
    dns: Option<ScopedDns>,
    threat: Arc<ThreatData>,
    progress: Option<Progress>,
}

impl Scanner {
    pub fn new(client: ScopedClient, active: bool) -> Self {
        Self::with_registry(client, active, default_registry())
    }

    pub fn with_registry(client: ScopedClient, active: bool, registry: Vec<Box<dyn Check>>) -> Self {
        Scanner { client, registry, active, dns: None, threat: Arc::new(ThreatData::seed()), progress: None }
    }

    /// Give checks DNS access. The resolver is wrapped so it can only ever query in-scope names.
    pub fn with_dns(mut self, resolver: Arc<dyn Dns>) -> Self {
        self.dns = Some(ScopedDns::new(resolver, self.client.clone()));
        self
    }

    pub fn with_threat(mut self, threat: Arc<ThreatData>) -> Self {
        self.threat = threat;
        self
    }

    pub fn with_progress(mut self, p: Progress) -> Self {
        self.progress = Some(p);
        self
    }

    fn emit(&self, e: ScanEvent) {
        if let Some(p) = &self.progress {
            p(e);
        }
    }

    pub async fn scan_host(&self, host: &HostEntry) -> HostResult {
        let mut result = HostResult {
            host: host.host.clone(),
            reachable: true,
            skipped_checks: vec![],
            errors: vec![],
            checks_completed: vec![],
            notes: vec![],
            manual_review: vec![],
            findings: vec![],
        };

        self.emit(ScanEvent::HostStarted { host: host.host.clone() });
        // Preflight so an unreachable host is reported as unreachable, not as "clean".
        if let Err(e) = self.client.get(&host.base_url(), "preflight").await {
            result.reachable = false;
            result.errors.push(format!("preflight: {e}"));
            self.emit(ScanEvent::HostFinished { host: host.host.clone(), reachable: false, findings: 0 });
            return result;
        }

        let active_here = self.active && host.active_ok;
        let cap = if active_here { self.client.active_cap() } else { None };
        let ctx = CheckContext::new(self.client.clone(), host.clone(), cap)
            .with_dns(self.dns.clone())
            .with_threat(self.threat.clone());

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
            self.emit(ScanEvent::CheckStarted { host: host.host.clone(), check: check.id().to_string() });
            let found = check.run(&ctx).await;
            self.emit(ScanEvent::CheckFinished { host: host.host.clone(), check: check.id().to_string(), findings: found.len() });
            result.findings.extend(found);
            if !ctx.check_failed(check.id()) && !self.client.is_stopped() {
                result.checks_completed.push(check.id().to_string());
            }
        }
        result.errors.extend(ctx.take_errors());
        result.manual_review = crate::checklist::build(&ctx.signals());
        self.emit(ScanEvent::HostFinished { host: host.host.clone(), reachable: true, findings: result.findings.len() });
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
