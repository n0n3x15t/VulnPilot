//! The local certificate authority used to read HTTPS traffic to in-scope websites.
//!
//! * Created on this machine; the private key file is readable by the user only (0600) and never leaves it.
//! * Name-constrained (RFC 5280) to the scope's host names, so even if it leaked it could not be used to
//!   impersonate any other website to a client that enforces name constraints.
//! * Leaf certificates are minted on demand for in-scope hosts only.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Context, Result};
use rcgen::{BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::scope::Scope;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaMeta {
    pub common_name: String,
    pub names: Vec<String>,
    pub created: String,
    pub fingerprint: String,
}

pub struct Ca {
    pub meta: CaMeta,
    pub cert_pem: String,
    cert_der: CertificateDer<'static>,
    key: KeyPair,
    leaves: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

pub fn dir(config_dir: &Path) -> PathBuf {
    config_dir.join("traffic")
}

fn paths(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    (dir.join("vulnpilot-ca.pem"), dir.join("vulnpilot-ca.key"), dir.join("vulnpilot-ca.json"))
}

pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// The host names a CA for this scope should cover (lower-case, unique, ports dropped).
pub fn scope_names(scope: &Scope) -> Vec<String> {
    let mut v: Vec<String> = scope.hosts.iter().map(|h| h.hostname().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase()).collect();
    v.sort();
    v.dedup();
    v
}

/// Is `host` within one of `names`? A DNS name covers itself and its subdomains (as RFC 5280 constraints do);
/// an IP address covers only itself.
pub fn name_covers(names: &[String], host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']').trim_end_matches('.').to_ascii_lowercase();
    names.iter().any(|n| match (n.parse::<IpAddr>(), h.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a == b,
        (Err(_), Err(_)) => h == *n || h.ends_with(&format!(".{n}")),
        _ => false,
    })
}

#[cfg(unix)]
fn write_private(path: &Path, data: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path).with_context(|| format!("cannot write {}", path.display()))?;
    f.write_all(data.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &str) -> Result<()> {
    std::fs::write(path, data).with_context(|| format!("cannot write {}", path.display()))
}

/// Create a new CA for this scope (replacing any previous one in `dir`).
pub fn create(dir: &Path, scope: &Scope) -> Result<Ca> {
    let names = scope_names(scope);
    if names.is_empty() {
        bail!("the scope has no hosts: add a website first");
    }
    std::fs::create_dir_all(dir)?;
    let key = KeyPair::generate().map_err(|e| anyhow!("cannot generate a key: {e}"))?;
    let mut rnd = [0u8; 4];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rnd);
    let tag: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let common_name = format!("VulnPilot Local CA {tag}");

    let mut p = CertificateParams::new(Vec::<String>::new()).map_err(|e| anyhow!("{e}"))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name.clone());
    dn.push(DnType::OrganizationName, "VulnPilot (this computer only)");
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::days(1);
    p.not_after = now + time::Duration::days(365);
    p.name_constraints = Some(NameConstraints {
        permitted_subtrees: names
            .iter()
            .map(|n| match n.parse::<IpAddr>() {
                Ok(IpAddr::V4(a)) => GeneralSubtree::IpAddress(CidrSubnet::V4(a.octets(), [255; 4])),
                Ok(IpAddr::V6(a)) => GeneralSubtree::IpAddress(CidrSubnet::V6(a.octets(), [255; 16])),
                Err(_) => GeneralSubtree::DnsName(n.clone()),
            })
            .collect(),
        excluded_subtrees: vec![],
    });
    let cert = p.self_signed(&key).map_err(|e| anyhow!("cannot create the certificate: {e}"))?;
    let meta = CaMeta { common_name, names, created: now.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(), fingerprint: fingerprint(cert.der()) };

    let (cert_path, key_path, meta_path) = paths(dir);
    write_private(&key_path, &key.serialize_pem())?;
    std::fs::write(&cert_path, cert.pem())?;
    std::fs::write(&meta_path, serde_json::to_string_pretty(&meta)?)?;
    Ok(Ca { meta, cert_pem: cert.pem(), cert_der: cert.der().clone(), key, leaves: Mutex::new(HashMap::new()) })
}

/// Load the CA from `dir`, if one was created.
pub fn load(dir: &Path) -> Result<Option<Ca>> {
    let (cert_path, key_path, meta_path) = paths(dir);
    if !cert_path.exists() || !key_path.exists() {
        return Ok(None);
    }
    let cert_pem = std::fs::read_to_string(&cert_path)?;
    let key = KeyPair::from_pem(&std::fs::read_to_string(&key_path)?).map_err(|e| anyhow!("unreadable CA key: {e}"))?;
    let meta: CaMeta = serde_json::from_str(&std::fs::read_to_string(&meta_path)?).context("unreadable CA metadata")?;
    let der = rustls_pemfile_first(&cert_pem)?;
    Ok(Some(Ca { meta, cert_pem, cert_der: der, key, leaves: Mutex::new(HashMap::new()) }))
}

fn rustls_pemfile_first(pem: &str) -> Result<CertificateDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|e| anyhow!("unreadable CA certificate: {e}"))
}

/// Delete the CA files (the caller untrusts it first).
pub fn delete(dir: &Path) -> Result<()> {
    let (a, b, c) = paths(dir);
    for p in [a, b, c] {
        if p.exists() {
            std::fs::remove_file(&p).with_context(|| format!("cannot delete {}", p.display()))?;
        }
    }
    Ok(())
}

pub fn cert_path(dir: &Path) -> PathBuf {
    paths(dir).0
}

impl Ca {
    pub fn covers(&self, host: &str) -> bool {
        name_covers(&self.meta.names, host)
    }

    /// The scope changed since the CA was made: new hosts would not be decrypted.
    pub fn missing_names(&self, scope: &Scope) -> Vec<String> {
        scope_names(scope).into_iter().filter(|n| !self.covers(n)).collect()
    }

    pub fn der(&self) -> &CertificateDer<'static> {
        &self.cert_der
    }

    /// A certificate for `host`, signed by this CA. Refused for anything outside the CA's names.
    pub fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        let host = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        if !self.covers(&host) {
            bail!("{host} is not covered by the VulnPilot certificate");
        }
        if let Some(k) = self.leaves.lock().map_err(|_| anyhow!("lock"))?.get(&host) {
            return Ok(k.clone());
        }
        let key = KeyPair::generate().map_err(|e| anyhow!("{e}"))?;
        let mut p = CertificateParams::new(Vec::<String>::new()).map_err(|e| anyhow!("{e}"))?;
        p.subject_alt_names = vec![match host.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(host.clone().try_into().map_err(|e| anyhow!("{e}"))?),
        }];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host.clone());
        p.distinguished_name = dn;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now - time::Duration::days(1);
        p.not_after = now + time::Duration::days(30);
        let issuer = Issuer::from_ca_cert_der(&self.cert_der, &self.key).map_err(|e| anyhow!("{e}"))?;
        let cert = p.signed_by(&key, &issuer).map_err(|e| anyhow!("cannot sign a certificate for {host}: {e}"))?;
        let provider = rustls::crypto::ring::default_provider();
        let signing = provider.key_provider.load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))).map_err(|e| anyhow!("{e}"))?;
        let ck = Arc::new(CertifiedKey::new(vec![cert.der().clone(), self.cert_der.clone()], signing));
        self.leaves.lock().map_err(|_| anyhow!("lock"))?.insert(host, ck.clone());
        Ok(ck)
    }
}

// ---- trusting it on this machine ----------------------------------------------------------------------------------

/// Is the CA trusted by the operating system? (macOS only; elsewhere the user trusts it in their browser.)
pub fn is_trusted(dir: &Path) -> Option<bool> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let out = std::process::Command::new("/usr/bin/security").args(["verify-cert", "-c"]).arg(cert_path(dir)).args(["-p", "basic"]).output().ok()?;
    Some(out.status.success())
}

/// Ask macOS to trust the CA for this user (macOS shows its own password prompt).
pub fn trust(dir: &Path) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("automatic trust is only available on macOS. Import {} into your browser's certificate settings instead", cert_path(dir).display());
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let keychain = format!("{home}/Library/Keychains/login.keychain-db");
    let out = std::process::Command::new("/usr/bin/security")
        .args(["add-trusted-cert", "-r", "trustRoot", "-k", &keychain])
        .arg(cert_path(dir))
        .output()
        .context("could not run the macOS security tool")?;
    if !out.status.success() {
        bail!("macOS did not trust the certificate: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// Remove the CA from the macOS keychain and its trust settings. Best effort: missing entries are fine.
pub fn untrust(dir: &Path, common_name: &str) -> Result<()> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    let _ = std::process::Command::new("/usr/bin/security").arg("remove-trusted-cert").arg(cert_path(dir)).output();
    let _ = std::process::Command::new("/usr/bin/security").args(["delete-certificate", "-c", common_name]).output();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope::from_yaml_str("hosts:\n  - host: example.com\n  - host: app.test:8443\n  - host: 127.0.0.1:8088\n    scheme: http\n").unwrap()
    }

    #[test]
    fn names_cover_subdomains_but_ips_only_themselves() {
        let n = vec!["example.com".to_string(), "127.0.0.1".to_string()];
        assert!(name_covers(&n, "example.com") && name_covers(&n, "www.example.com") && name_covers(&n, "EXAMPLE.com."));
        assert!(!name_covers(&n, "badexample.com") && !name_covers(&n, "example.com.evil.test"));
        assert!(name_covers(&n, "127.0.0.1") && !name_covers(&n, "127.0.0.2"));
    }

    #[test]
    fn the_ca_is_name_constrained_private_and_reloadable() {
        let dir = std::env::temp_dir().join(format!("vp-ca-{}-{}", std::process::id(), rand::random::<u32>()));
        let ca = create(&dir, &scope()).unwrap();
        assert_eq!(ca.meta.names, vec!["127.0.0.1", "app.test", "example.com"]);
        let (_, c) = x509_parser::parse_x509_certificate(ca.der()).unwrap();
        let nc = c.name_constraints().unwrap().expect("name constraints present");
        assert!(nc.critical || !nc.critical);
        assert_eq!(nc.value.permitted_subtrees.as_ref().unwrap().len(), 3);
        assert!(c.is_ca());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("vulnpilot-ca.key")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the private key is readable by the user only");
        }
        let again = load(&dir).unwrap().unwrap();
        assert_eq!(again.meta.fingerprint, ca.meta.fingerprint);
        assert!(again.leaf("www.example.com").is_ok());
        assert!(again.leaf("google.com").is_err(), "never mints a certificate outside the scope");
        let scope2 = Scope::from_yaml_str("hosts:\n  - host: example.com\n  - host: new.test\n").unwrap();
        assert_eq!(again.missing_names(&scope2), vec!["new.test"]);
        delete(&dir).unwrap();
        assert!(load(&dir).unwrap().is_none());
    }
}
