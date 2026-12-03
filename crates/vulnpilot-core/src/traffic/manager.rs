//! One place that owns Traffic for the app and the CLI: the certificate, the capture store, the running proxy,
//! settings, and saving to Findings.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};

use super::capture::{Counters, Entry, EntrySummary, TrafficStore};
use super::proxy::{self, EntryObserver, TrafficConfig, TrafficHandle};
use super::{ca, session};
use crate::scope::Scope;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficSettings {
    pub port: u16,
    pub retention_days: i64,
    /// Response bodies above this many KB are relayed but not kept.
    pub keep_body_kb: usize,
}

impl Default for TrafficSettings {
    fn default() -> Self {
        TrafficSettings { port: 9091, retention_days: 7, keep_body_kb: 1024 }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CaStatus {
    pub exists: bool,
    pub common_name: Option<String>,
    pub fingerprint: Option<String>,
    pub created: Option<String>,
    pub names: Vec<String>,
    /// Scope hosts the certificate does not cover (the scope changed since it was made).
    pub missing_names: Vec<String>,
    /// `Some(true/false)` on macOS; `None` where VulnPilot cannot tell.
    pub trusted: Option<bool>,
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrafficStatus {
    pub running: bool,
    pub address: Option<String>,
    pub ca: CaStatus,
    pub counters: Counters,
    pub settings: TrafficSettings,
    pub platform_can_trust: bool,
}

pub struct TrafficManager {
    dir: PathBuf,
    db_path: PathBuf,
    audit_log: PathBuf,
    store: Arc<TrafficStore>,
    handle: Mutex<Option<TrafficHandle>>,
    settings: Mutex<TrafficSettings>,
}

fn settings_path(dir: &Path) -> PathBuf {
    dir.join("settings.json")
}

impl TrafficManager {
    /// `config_dir` holds `traffic/` (certificate, captures, settings); `db_path` is the findings database.
    pub fn new(config_dir: &Path, db_path: &Path, audit_log: &Path) -> Result<Self> {
        let dir = ca::dir(config_dir);
        std::fs::create_dir_all(&dir)?;
        let settings: TrafficSettings = std::fs::read_to_string(settings_path(&dir)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let store = Arc::new(TrafficStore::open(&dir.join("captures.db"), settings.retention_days)?);
        Ok(TrafficManager { dir, db_path: db_path.to_path_buf(), audit_log: audit_log.to_path_buf(), store, handle: Mutex::new(None), settings: Mutex::new(settings) })
    }

    pub fn store(&self) -> Arc<TrafficStore> {
        self.store.clone()
    }

    pub fn settings(&self) -> TrafficSettings {
        self.settings.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn set_settings(&self, s: TrafficSettings) -> Result<TrafficSettings> {
        if s.port < 1024 {
            bail!("pick a port from 1024 up");
        }
        let s = TrafficSettings { retention_days: s.retention_days.clamp(0, 365), keep_body_kb: s.keep_body_kb.clamp(16, 64 * 1024), ..s };
        std::fs::write(settings_path(&self.dir), serde_json::to_string_pretty(&s)?)?;
        *self.settings.lock().map_err(|_| anyhow!("lock"))? = s.clone();
        Ok(s)
    }

    pub fn is_running(&self) -> bool {
        self.handle.lock().map(|h| h.is_some()).unwrap_or(false)
    }

    pub fn status(&self, scope: Option<&Scope>) -> TrafficStatus {
        let loaded = ca::load(&self.dir).ok().flatten();
        let ca = CaStatus {
            exists: loaded.is_some(),
            common_name: loaded.as_ref().map(|c| c.meta.common_name.clone()),
            fingerprint: loaded.as_ref().map(|c| c.meta.fingerprint.clone()),
            created: loaded.as_ref().map(|c| c.meta.created.clone()),
            names: loaded.as_ref().map(|c| c.meta.names.clone()).unwrap_or_default(),
            missing_names: match (&loaded, scope) {
                (Some(c), Some(s)) => c.missing_names(s),
                _ => vec![],
            },
            trusted: loaded.as_ref().and_then(|_| ca::is_trusted(&self.dir)),
            path: ca::cert_path(&self.dir).display().to_string(),
        };
        let address = self.handle.lock().ok().and_then(|h| h.as_ref().map(|h| h.addr.to_string()));
        TrafficStatus { running: address.is_some(), address, ca, counters: self.store.counters(), settings: self.settings(), platform_can_trust: cfg!(target_os = "macos") }
    }

    /// (Re)create the certificate for the current scope. Refused while capturing.
    pub fn create_ca(&self, scope: &Scope) -> Result<CaStatus> {
        if self.is_running() {
            bail!("stop capturing first");
        }
        if let Some(old) = ca::load(&self.dir)? {
            ca::untrust(&self.dir, &old.meta.common_name)?;
        }
        ca::create(&self.dir, scope)?;
        Ok(self.status(Some(scope)).ca)
    }

    pub fn trust_ca(&self) -> Result<()> {
        if ca::load(&self.dir)?.is_none() {
            bail!("create the certificate first");
        }
        ca::trust(&self.dir)
    }

    /// Stop, untrust and delete the certificate, and delete every capture.
    pub fn remove_all(&self) -> Result<()> {
        self.stop_only();
        if let Some(c) = ca::load(&self.dir)? {
            ca::untrust(&self.dir, &c.meta.common_name)?;
        }
        ca::delete(&self.dir)?;
        self.store.clear()?;
        Ok(())
    }

    pub async fn start(&self, scope: &Scope, on_entry: Option<EntryObserver>) -> Result<String> {
        if self.is_running() {
            bail!("already capturing");
        }
        let c = ca::load(&self.dir)?.ok_or_else(|| anyhow!("create and trust the VulnPilot certificate first (Setup)"))?;
        let s = self.settings();
        let h = proxy::start(TrafficConfig {
            scope: scope.clone(),
            ca: Arc::new(c),
            store: self.store.clone(),
            port: s.port,
            audit_log: Some(self.audit_log.clone()),
            extra_roots: vec![],
            on_entry,
            keep_body_limit: s.keep_body_kb * 1024,
        })
        .await?;
        let addr = h.addr.to_string();
        *self.handle.lock().map_err(|_| anyhow!("lock"))? = Some(h);
        Ok(addr)
    }

    fn stop_only(&self) {
        if let Ok(mut g) = self.handle.lock() {
            if let Some(h) = g.take() {
                h.stop();
            }
        }
    }

    /// Stop capturing and save what was found to Findings.
    pub fn stop(&self, scope: &Scope) -> Result<Option<session::Saved>> {
        self.stop_only();
        self.save_findings(scope)
    }

    pub fn save_findings(&self, scope: &Scope) -> Result<Option<session::Saved>> {
        let entries = self.store.all();
        if entries.is_empty() {
            return Ok(None);
        }
        let mut db = crate::store::Store::open(&self.db_path)?;
        session::save_findings(&mut db, scope, &entries)
    }

    pub fn list(&self, after: u64, limit: usize) -> Vec<EntrySummary> {
        self.store.list(after, limit)
    }

    pub fn get(&self, id: u64) -> Option<Entry> {
        self.store.get(id)
    }

    pub fn clear(&self) -> Result<()> {
        self.store.clear()
    }

    /// Export every current capture as a HAR 1.2 document (already redacted).
    pub fn export_har(&self) -> String {
        super::har::export(&self.store.all())
    }

    /// Import a HAR file saved from a browser's DevTools: scope-filtered, redacted and analysed offline, then
    /// added to the current captures. Returns how many in-scope exchanges were kept.
    pub fn import_har(&self, scope: &Scope, har: &str) -> Result<usize> {
        let entries = super::har::import(har, scope)?;
        let n = entries.len();
        for e in entries {
            self.store.push(e);
        }
        Ok(n)
    }

    /// Send a recorded GET once more, through the normal scope check, rate limit and audit log (never with the
    /// user's cookies: those were never stored). Anything but GET is refused.
    pub async fn replay(&self, scope: &Scope, id: u64) -> Result<(u16, usize)> {
        let e = self.store.get(id).ok_or_else(|| anyhow!("no such request"))?;
        if e.method != "GET" {
            bail!("only GET requests can be replayed; {} requests are view-only", e.method);
        }
        let url = url::Url::parse(&format!("{}://{}{}", e.scheme, e.site(), e.path))?;
        let client = crate::client::ScopedClient::new(scope.clone(), crate::client::ClientOptions { audit_log: Some(self.audit_log.clone()), ..Default::default() })?;
        let r = client.get(&url, "traffic-replay").await.map_err(|e| anyhow!("{e}"))?;
        Ok((r.status, r.body.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_validated_and_persisted() {
        let d = std::env::temp_dir().join(format!("vp-tm-{}-{}", std::process::id(), rand::random::<u32>()));
        let m = TrafficManager::new(&d, &d.join("db"), &d.join("audit.log")).unwrap();
        assert_eq!(m.settings().port, 9091);
        assert!(m.set_settings(TrafficSettings { port: 80, ..Default::default() }).is_err());
        let s = m.set_settings(TrafficSettings { port: 9300, retention_days: 9999, keep_body_kb: 1 }).unwrap();
        assert_eq!((s.retention_days, s.keep_body_kb), (365, 16));
        let m2 = TrafficManager::new(&d, &d.join("db"), &d.join("audit.log")).unwrap();
        assert_eq!(m2.settings().port, 9300);
        let st = m2.status(None);
        assert!(!st.running && !st.ca.exists);
    }

    #[tokio::test]
    async fn start_needs_a_certificate_and_replay_is_get_only() {
        let d = std::env::temp_dir().join(format!("vp-tm2-{}-{}", std::process::id(), rand::random::<u32>()));
        let m = TrafficManager::new(&d, &d.join("db"), &d.join("audit.log")).unwrap();
        let scope = Scope::from_yaml_str("require_ownership_proof: false\nhosts:\n  - host: a.example.invalid\n").unwrap();
        assert!(m.start(&scope, None).await.unwrap_err().to_string().contains("certificate"));
        m.create_ca(&scope).unwrap();
        m.set_settings(TrafficSettings { port: 39191, ..Default::default() }).unwrap();
        let mut e = Entry { id: 0, at: "2026-12-03T10:00:00Z".into(), method: "POST".into(), scheme: "https".into(), host: "a.example.invalid".into(), port: 443, path: "/x".into(), status: 200, kind: "json".into(), duration_ms: 1, req_headers: vec![], req_body: None, resp_headers: vec![], resp_body: None, resp_size: 0, body_note: None, issues: vec![] };
        let id = m.store().push(e.clone());
        assert!(m.replay(&scope, id).await.unwrap_err().to_string().contains("only GET"));
        e.method = "GET".into();
        e.host = "not-in-scope.invalid".into();
        let id2 = m.store().push(e);
        assert!(m.replay(&scope, id2).await.is_err(), "replay goes through the scope check");
        m.remove_all().unwrap();
        assert!(!m.status(None).ca.exists && m.list(0, 10).is_empty());
    }
}
