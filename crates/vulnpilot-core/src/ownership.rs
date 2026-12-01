//! Ownership proof. Before scanning a host the tool looks for a DNS TXT record
//! `vulnpilot-verify.<host>` (or `_vulnpilot.<host>`) containing a locally stored token.
//! Fail closed: no valid token means the host is skipped.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use async_trait::async_trait;

pub const PRIMARY_LABEL: &str = "vulnpilot-verify";
pub const ALT_LABEL: &str = "_vulnpilot";

/// Per-host random tokens, persisted in the local config dir.
pub struct TokenStore {
    path: PathBuf,
    tokens: BTreeMap<String, String>,
}

impl TokenStore {
    pub fn load(path: &Path) -> Result<TokenStore> {
        let tokens = match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s).with_context(|| format!("corrupt token file {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        Ok(TokenStore { path: path.to_path_buf(), tokens })
    }

    pub fn get(&self, host: &str) -> Option<&str> {
        self.tokens.get(&host.to_ascii_lowercase()).map(String::as_str)
    }

    /// Returns the host's token, creating and saving one on first use.
    pub fn token_for(&mut self, host: &str) -> Result<String> {
        let key = host.to_ascii_lowercase();
        if let Some(t) = self.tokens.get(&key) {
            return Ok(t.clone());
        }
        let token = format!("{:032x}", rand::random::<u128>());
        self.tokens.insert(key, token.clone());
        self.save()?;
        Ok(token)
    }

    fn save(&self) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&self.path, serde_json::to_string_pretty(&self.tokens)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}

/// The TXT value the operator publishes.
pub fn txt_value(token: &str) -> String {
    format!("vulnpilot-verify={token}")
}

pub fn record_names(hostname: &str) -> [String; 2] {
    [format!("{PRIMARY_LABEL}.{hostname}"), format!("{ALT_LABEL}.{hostname}")]
}

#[async_trait]
pub trait TxtResolver: Send + Sync {
    /// All TXT strings at `name`. A missing record is `Ok(vec![])`, not an error.
    async fn txt(&self, name: &str) -> Result<Vec<String>>;
}

pub struct DnsResolver {
    inner: hickory_resolver::TokioResolver,
}

impl DnsResolver {
    pub fn system() -> Result<DnsResolver> {
        Ok(DnsResolver { inner: hickory_resolver::TokioResolver::builder_tokio()?.build() })
    }
}

#[async_trait]
impl TxtResolver for DnsResolver {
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
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verification {
    Verified { record: String },
    /// A record exists but does not contain our token.
    WrongToken,
    NoRecord,
    /// DNS failed; we cannot prove ownership, so this fails closed too.
    LookupFailed(String),
}

impl Verification {
    pub fn is_verified(&self) -> bool {
        matches!(self, Verification::Verified { .. })
    }
}

pub async fn verify_host(resolver: &dyn TxtResolver, hostname: &str, token: &str) -> Verification {
    let mut saw_record = false;
    let mut last_err = None;
    for name in record_names(hostname) {
        match resolver.txt(&name).await {
            Ok(values) => {
                if values.iter().any(|v| v.contains(token)) {
                    return Verification::Verified { record: name };
                }
                saw_record |= !values.is_empty();
            }
            Err(e) => last_err = Some(e.to_string()),
        }
    }
    if saw_record {
        Verification::WrongToken
    } else if let Some(e) = last_err {
        Verification::LookupFailed(e)
    } else {
        Verification::NoRecord
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Mock(HashMap<String, Result<Vec<String>, String>>);

    #[async_trait]
    impl TxtResolver for Mock {
        async fn txt(&self, name: &str) -> Result<Vec<String>> {
            match self.0.get(name) {
                Some(Ok(v)) => Ok(v.clone()),
                Some(Err(e)) => Err(anyhow::anyhow!(e.clone())),
                None => Ok(vec![]),
            }
        }
    }

    fn mock(entries: &[(&str, Result<Vec<&str>, &str>)]) -> Mock {
        Mock(
            entries
                .iter()
                .map(|(k, v)| {
                    (
                        k.to_string(),
                        v.clone().map(|v| v.into_iter().map(String::from).collect()).map_err(String::from),
                    )
                })
                .collect(),
        )
    }

    #[tokio::test]
    async fn verified_via_primary_or_alternate_label() {
        let m = mock(&[("vulnpilot-verify.a.test", Ok(vec!["vulnpilot-verify=tok123"]))]);
        assert_eq!(
            verify_host(&m, "a.test", "tok123").await,
            Verification::Verified { record: "vulnpilot-verify.a.test".into() }
        );
        let m = mock(&[("_vulnpilot.a.test", Ok(vec!["x", "vulnpilot-verify=tok123"]))]);
        assert!(verify_host(&m, "a.test", "tok123").await.is_verified());
    }

    #[tokio::test]
    async fn fails_closed() {
        let wrong = mock(&[("vulnpilot-verify.a.test", Ok(vec!["vulnpilot-verify=other"]))]);
        assert_eq!(verify_host(&wrong, "a.test", "tok123").await, Verification::WrongToken);
        assert_eq!(verify_host(&mock(&[]), "a.test", "tok123").await, Verification::NoRecord);
        let down = mock(&[("vulnpilot-verify.a.test", Err("servfail"))]);
        assert!(matches!(verify_host(&down, "a.test", "tok123").await, Verification::LookupFailed(_)));
    }

    #[test]
    fn tokens_are_random_stable_and_persisted() {
        let dir = std::env::temp_dir().join(format!("vp-tok-{}-{}", std::process::id(), rand::random::<u32>()));
        let path = dir.join("tokens.json");
        let mut s = TokenStore::load(&path).unwrap();
        assert!(s.get("a.test").is_none());
        let t1 = s.token_for("A.test").unwrap();
        assert_eq!(t1.len(), 32);
        assert_eq!(s.token_for("a.test").unwrap(), t1);
        assert_ne!(s.token_for("b.test").unwrap(), t1);
        let s2 = TokenStore::load(&path).unwrap();
        assert_eq!(s2.get("a.test"), Some(t1.as_str()));
        assert_eq!(txt_value(&t1), format!("vulnpilot-verify={t1}"));
    }
}
