//! `scope.yaml`: the allowlist every outbound request is checked against.

use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    #[default]
    Internet,
    Internal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Sensitivity {
    High,
    #[default]
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    #[default]
    Https,
    Http,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Https => "https",
            Scheme::Http => "http",
        }
    }
    pub fn default_port(self) -> u16 {
        match self {
            Scheme::Https => 443,
            Scheme::Http => 80,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostEntry {
    /// `example.com` or `example.com:8443`. Without a port only the scheme's default port is in scope.
    pub host: String,
    #[serde(default)]
    pub exposure: Exposure,
    #[serde(default)]
    pub data_sensitivity: Sensitivity,
    /// May active-tier checks run here?
    #[serde(default)]
    pub active_ok: bool,
    #[serde(default)]
    pub scheme: Scheme,

    #[serde(skip)]
    hostname: String,
    #[serde(skip)]
    port: u16,
}

impl HostEntry {
    /// Host name without the port (what DNS ownership proofs are published under).
    pub fn hostname(&self) -> &str {
        &self.hostname
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn base_url(&self) -> Url {
        Url::parse(&format!("{}://{}", self.scheme.as_str(), self.host)).expect("validated at load")
    }

    /// Strict match: http(s) only, no userinfo, same host, same effective port.
    pub fn matches(&self, url: &Url) -> bool {
        if url.scheme() != "http" && url.scheme() != "https" {
            return false;
        }
        if !url.username().is_empty() || url.password().is_some() {
            return false;
        }
        match (url.host_str(), url.port_or_known_default()) {
            (Some(h), Some(p)) => h.eq_ignore_ascii_case(&self.hostname) && p == self.port,
            _ => false,
        }
    }

    fn finish(&mut self) -> Result<()> {
        let raw = self.host.trim().to_ascii_lowercase();
        if raw.is_empty() || raw.contains('*') || raw.contains('/') || raw.contains("://") || raw.contains('@') {
            bail!("invalid host {:?}: use a bare host or host:port (no scheme, path or wildcard)", self.host);
        }
        let url = Url::parse(&format!("{}://{}", self.scheme.as_str(), raw))
            .with_context(|| format!("invalid host {:?}", self.host))?;
        let Some(h) = url.host_str() else { bail!("invalid host {:?}", self.host) };
        self.hostname = h.to_string();
        self.port = url.port_or_known_default().unwrap_or(self.scheme.default_port());
        self.host = raw;
        Ok(())
    }
}

fn default_rate() -> u32 {
    5
}
fn default_conc() -> usize {
    4
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scope {
    #[serde(default = "default_rate")]
    pub rate_limit_per_sec: u32,
    #[serde(default = "default_conc")]
    pub max_concurrency: usize,
    /// Fail closed by default.
    #[serde(default = "default_true")]
    pub require_ownership_proof: bool,
    pub hosts: Vec<HostEntry>,
}

impl Scope {
    pub fn load(path: &Path) -> Result<Scope> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read scope file {}", path.display()))?;
        Self::from_yaml_str(&text).with_context(|| format!("invalid scope file {}", path.display()))
    }

    pub fn from_yaml_str(yaml: &str) -> Result<Scope> {
        let mut s: Scope = serde_yaml::from_str(yaml)?;
        if s.rate_limit_per_sec == 0 {
            bail!("rate_limit_per_sec must be at least 1");
        }
        if s.max_concurrency == 0 {
            bail!("max_concurrency must be at least 1");
        }
        if s.hosts.is_empty() {
            bail!("scope has no hosts: refusing to run with an empty scope");
        }
        for h in &mut s.hosts {
            h.finish()?;
        }
        let mut seen = std::collections::HashSet::new();
        for h in &s.hosts {
            if !seen.insert((h.hostname.clone(), h.port)) {
                bail!("duplicate host in scope: {}", h.host);
            }
        }
        Ok(s)
    }

    /// The host entry that authorizes `url`, if any. The single scope decision in the program.
    pub fn find(&self, url: &Url) -> Option<&HostEntry> {
        self.hosts.iter().find(|h| h.matches(url))
    }

    /// Look up by the `host` string as written in scope.yaml (case-insensitive).
    pub fn find_host(&self, host: &str) -> Option<&HostEntry> {
        let host = host.trim().to_ascii_lowercase();
        self.hosts.iter().find(|h| h.host == host || h.hostname == host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = "
rate_limit_per_sec: 5
max_concurrency: 4
require_ownership_proof: true
hosts:
  - host: Example.com
    exposure: internet
    data_sensitivity: high
    active_ok: false
  - host: app.example.com
    active_ok: true
  - host: 127.0.0.1:8080
    scheme: http
";

    #[test]
    fn parses_example_and_normalizes() {
        let s = Scope::from_yaml_str(YAML).unwrap();
        assert_eq!(s.hosts.len(), 3);
        assert_eq!(s.hosts[0].host, "example.com");
        assert_eq!(s.hosts[0].data_sensitivity, Sensitivity::High);
        assert!(!s.hosts[0].active_ok);
        assert!(s.hosts[1].active_ok);
        assert_eq!(s.hosts[2].port(), 8080);
    }

    #[test]
    fn defaults_fail_closed() {
        let s = Scope::from_yaml_str("hosts:\n  - host: a.example\n").unwrap();
        assert!(s.require_ownership_proof);
        assert!(!s.hosts[0].active_ok);
        assert_eq!(s.rate_limit_per_sec, 5);
    }

    #[test]
    fn matching_is_strict() {
        let s = Scope::from_yaml_str(YAML).unwrap();
        let ok = |u: &str| s.find(&Url::parse(u).unwrap()).is_some();
        assert!(ok("https://example.com/x"));
        assert!(ok("https://EXAMPLE.com/x"));
        assert!(ok("http://127.0.0.1:8080/a"));
        // wrong host, subdomain trick, different port, scheme downgrade, userinfo, non-http
        assert!(!ok("https://evil.com/"));
        assert!(!ok("https://example.com.evil.com/"));
        assert!(!ok("https://sub.example.com/"));
        assert!(!ok("https://example.com:8443/"));
        assert!(!ok("http://example.com/"));
        assert!(!ok("http://127.0.0.1:9999/"));
        assert!(!ok("https://user:pw@example.com/"));
        assert!(!ok("ftp://example.com/"));
        assert!(!ok("https://example.com@evil.com/"));
    }

    #[test]
    fn rejects_bad_scopes() {
        assert!(Scope::from_yaml_str("hosts: []").is_err());
        assert!(Scope::from_yaml_str("hosts:\n  - host: '*.example.com'\n").is_err());
        assert!(Scope::from_yaml_str("hosts:\n  - host: https://example.com\n").is_err());
        assert!(Scope::from_yaml_str("hosts:\n  - host: example.com/path\n").is_err());
        assert!(Scope::from_yaml_str("rate_limit_per_sec: 0\nhosts:\n  - host: a.example\n").is_err());
        assert!(Scope::from_yaml_str("hosts:\n  - host: a.example\n  - host: A.example\n").is_err());
    }

    #[test]
    fn find_host_by_name() {
        let s = Scope::from_yaml_str(YAML).unwrap();
        assert!(s.find_host("EXAMPLE.com").is_some());
        assert!(s.find_host("nope.com").is_none());
    }
}
