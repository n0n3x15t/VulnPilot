//! `sync` and `kev check` as library functions (the CLI just prints their results).
//!
//! * KEV: download the CISA catalog, store it, and report entries that are new since the last sync.
//! * EPSS: refresh scores, but only for CVEs we actually hold (findings, dependency advisories).
//! * OSV: re-ask for every package version we have cached, so the next offline audit is current.
//! * KEV check: cross-match the CURRENT catalog against what you run; alert only on matches not already alerted.

use std::collections::BTreeSet;

use anyhow::Result;
use time::OffsetDateTime;

use crate::dep_audit::{osv_phase, AuditOptions};
use crate::epss;
use crate::feeds::FeedClient;
use crate::kev;
use crate::model::Finding;
use crate::store::Store;
use crate::store_feeds::{KevMatch, KevSync};

pub async fn sync_kev(store: &mut Store, feeds: &FeedClient) -> Result<KevSync> {
    let entries = kev::fetch_catalog(feeds).await?;
    store.sync_kev(&entries, OffsetDateTime::now_utc())
}

/// Returns how many EPSS scores were stored.
pub async fn sync_epss(store: &mut Store, feeds: &FeedClient) -> Result<usize> {
    let cves = store.known_cves()?;
    if cves.is_empty() {
        return Ok(0);
    }
    let scores = epss::fetch_epss(feeds, &cves).await?;
    store.upsert_epss(&scores, OffsetDateTime::now_utc())?;
    Ok(scores.len())
}

#[derive(Debug, Default)]
pub struct OsvRefresh {
    pub requested: usize,
    pub refreshed: usize,
    pub notes: Vec<String>,
}

/// Re-query every cached package version (ignoring cache age).
pub async fn refresh_osv(store: &mut Store, feeds: &FeedClient) -> Result<OsvRefresh> {
    let keys: BTreeSet<(String, String, String)> = store.osv_cached_keys()?.into_iter().collect();
    let mut out = OsvRefresh { requested: keys.len(), ..Default::default() };
    if keys.is_empty() {
        return Ok(out);
    }
    let opts = AuditOptions { refresh: true, ..Default::default() };
    let mut notes = Vec::new();
    let answers = osv_phase(store, feeds, &keys, &opts, OffsetDateTime::now_utc(), &mut notes).await;
    // an answer that fell back to the old cache is not a refresh
    out.refreshed = answers.values().filter(|a| a.stale_age_secs.is_none()).count();
    out.notes = notes;
    Ok(out)
}

#[derive(Debug)]
pub struct KevCheck {
    /// Every KEV CVE that affects something you run, soonest CISA due date first.
    pub matches: Vec<KevMatch>,
    /// The subset not yet alerted (this is what triggers an alert).
    pub new: Vec<KevMatch>,
}

pub fn kev_check(store: &mut Store) -> Result<KevCheck> {
    let matches = store.kev_matches()?;
    let still: BTreeSet<String> = matches.iter().map(|m| m.key.clone()).collect();
    // also forgets alerts for matches that have since been fixed, so a regression alerts again
    let already = store.kev_alerted_keys(&still)?;
    let new = matches.iter().filter(|m| !already.contains(&m.key)).cloned().collect();
    Ok(KevCheck { matches, new })
}

pub fn mark_alerted(store: &mut Store, matches: &[KevMatch]) -> Result<()> {
    let refs: Vec<&KevMatch> = matches.iter().collect();
    store.mark_kev_alerted(&refs, OffsetDateTime::now_utc())
}

/// The `kev check` de-duplication key for a finding that is exploited in the wild, so an alert that already
/// announced it (a scan or audit alert) is not repeated by the next `kev check`. Mirrors the keys built by
/// `Store::kev_matches`.
pub fn kev_key_for_finding(f: &Finding) -> Option<(String, String)> {
    let cve = f.cve.as_ref()?.to_ascii_uppercase();
    if !f.kev {
        return None;
    }
    if let Some(project) = f.host.strip_prefix("deps:") {
        let pkg = f.endpoint.split(" [").next()?;
        return Some((format!("pkg|{cve}|{project}|{pkg}"), cve));
    }
    Some((format!("host|{cve}|{}{}", f.host, f.endpoint), cve))
}

pub fn mark_findings_alerted(store: &mut Store, findings: &[&Finding]) -> Result<()> {
    let keys: Vec<(String, String)> = findings.iter().filter_map(|f| kev_key_for_finding(f)).collect();
    if keys.is_empty() {
        return Ok(());
    }
    store.mark_kev_keys(&keys, OffsetDateTime::now_utc())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Evidence, Severity, Tier};

    fn f(host: &str, endpoint: &str, cve: Option<&str>, kev: bool) -> Finding {
        let mut x = Finding::new("c", "t", Severity::High, Tier::Passive, host, endpoint, Evidence::new("r", "n", None), "fix");
        x.cve = cve.map(String::from);
        x.kev = kev;
        x
    }

    #[test]
    fn keys_mirror_the_ones_kev_matches_builds() {
        let pkg = f("deps:shop", "Packagist:facade/ignition@2.5.1 [GHSA-4qwp-7c67-jmcc]", Some("cve-2021-3129"), true);
        assert_eq!(kev_key_for_finding(&pkg), Some(("pkg|CVE-2021-3129|shop|Packagist:facade/ignition@2.5.1".into(), "CVE-2021-3129".into())));
        let host = f("staging.example.com", "/ [CVE-2021-41773]", Some("CVE-2021-41773"), true);
        assert_eq!(kev_key_for_finding(&host).unwrap().0, "host|CVE-2021-41773|staging.example.com/ [CVE-2021-41773]");
        assert_eq!(kev_key_for_finding(&f("h", "/", Some("CVE-1"), false)), None, "only KEV findings");
        assert_eq!(kev_key_for_finding(&f("h", "/", None, true)), None);
    }
}
