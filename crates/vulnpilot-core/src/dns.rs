//! DNS access. Names are in-scope too: checks only get a [`ScopedDns`], which refuses to query any
//! name that is not an in-scope host or a label under one (e.g. `_dmarc.<host>`), and audit-logs each lookup.

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;

use crate::client::ScopedClient;

#[async_trait]
pub trait Dns: Send + Sync {
    /// All TXT strings at `name`. A missing record is `Ok(vec![])`, not an error.
    async fn txt(&self, name: &str) -> Result<Vec<String>>;
    /// A/AAAA addresses of `name`. A missing record is `Ok(vec![])`.
    async fn ips(&self, name: &str) -> Result<Vec<IpAddr>>;
}

/// The real resolver (hickory, system configuration).
pub struct SystemDns {
    inner: hickory_resolver::TokioResolver,
}

impl SystemDns {
    pub fn new() -> Result<SystemDns> {
        Ok(SystemDns { inner: hickory_resolver::TokioResolver::builder_tokio()?.build() })
    }
}

#[async_trait]
impl Dns for SystemDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>> {
        match self.inner.txt_lookup(name).await {
            Ok(lookup) => Ok(lookup
                .iter()
                .map(|txt| txt.txt_data().iter().map(|b| String::from_utf8_lossy(b).into_owned()).collect::<String>())
                .collect()),
            Err(e) if e.is_no_records_found() => Ok(vec![]),
            Err(e) => Err(e.into()),
        }
    }

    async fn ips(&self, name: &str) -> Result<Vec<IpAddr>> {
        match self.inner.lookup_ip(name).await {
            Ok(lookup) => Ok(lookup.iter().collect()),
            Err(e) if e.is_no_records_found() => Ok(vec![]),
            Err(e) => Err(e.into()),
        }
    }
}

/// Wraps any [`Dns`] with the scope allowlist and the audit log.
#[derive(Clone)]
pub struct ScopedDns {
    inner: Arc<dyn Dns>,
    client: ScopedClient,
}

impl ScopedDns {
    pub fn new(inner: Arc<dyn Dns>, client: ScopedClient) -> Self {
        ScopedDns { inner, client }
    }

    fn allowed(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.client.scope().hosts.iter().any(|h| {
            let host = h.hostname();
            name == host || name.ends_with(&format!(".{host}"))
        })
    }

    pub async fn txt(&self, name: &str, check_id: &str) -> Result<Vec<String>> {
        if !self.allowed(name) {
            self.client.audit("DNS-TXT", name, "-", check_id, "BLOCKED:out-of-scope");
            anyhow::bail!("blocked: DNS name {name} is not in scope");
        }
        let r = self.inner.txt(name).await;
        self.client.audit("DNS-TXT", name, "-", check_id, if r.is_ok() { "ok" } else { "ERROR:dns" });
        r
    }

    pub async fn ips(&self, name: &str, check_id: &str) -> Result<Vec<IpAddr>> {
        if !self.allowed(name) {
            self.client.audit("DNS-A", name, "-", check_id, "BLOCKED:out-of-scope");
            anyhow::bail!("blocked: DNS name {name} is not in scope");
        }
        let r = self.inner.ips(name).await;
        self.client.audit("DNS-A", name, "-", check_id, if r.is_ok() { "ok" } else { "ERROR:dns" });
        r
    }
}
