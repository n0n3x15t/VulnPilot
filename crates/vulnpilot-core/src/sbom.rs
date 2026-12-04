//! CycloneDX 1.5 software bill of materials for a project, built from its lockfiles.
//!
//! Offline: reads your own project files (via [`crate::deps::discover`]); no network, no target host. The SBOM
//! lists every package found, and, when a dependency audit has already run, attaches what it learned as
//! CycloneDX `vulnerabilities` (advisory ids, fixed version, severity, known-exploited note). Pure and
//! unit-tested; the CLI and UI only write the returned JSON to a file.

use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::deps::{Package, CRATES, GO, NPM, PACKAGIST, PYPI, RUBYGEMS};
use crate::store_feeds::DepRow;

/// Percent-encode the characters a purl component must not contain raw.
fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Package URL (purl) for a package, or `None` for an ecosystem we do not map.
pub fn purl(eco: &str, name: &str, version: &str) -> Option<String> {
    let v = enc(version);
    Some(match eco {
        e if e == NPM => match name.strip_prefix('@').and_then(|r| r.split_once('/')) {
            Some((scope, n)) => format!("pkg:npm/%40{}/{}@{v}", enc(scope), enc(n)),
            None => format!("pkg:npm/{}@{v}", enc(name)),
        },
        // PyPI names are case-insensitive and `_` / `.` equal `-`; purl wants the normalised form.
        e if e == PYPI => format!("pkg:pypi/{}@{v}", enc(&name.to_ascii_lowercase().replace(['_', '.'], "-"))),
        e if e == CRATES => format!("pkg:cargo/{}@{v}", enc(name)),
        e if e == RUBYGEMS => format!("pkg:gem/{}@{v}", enc(name)),
        e if e == GO => format!("pkg:golang/{}@{v}", name.split('/').map(enc).collect::<Vec<_>>().join("/")),
        e if e == PACKAGIST => format!("pkg:composer/{}@{v}", name.split('/').map(enc).collect::<Vec<_>>().join("/")),
        _ => return None,
    })
}

fn cdx_severity(s: crate::model::Severity) -> &'static str {
    use crate::model::Severity::*;
    match s {
        Critical => "critical",
        High => "high",
        Medium => "medium",
        Low => "low",
        Info => "info",
    }
}

/// Build the BOM. `packages` must be the project's discovered packages; `audit` the latest audit rows for it
/// (may be empty). Packages with no pinned version are left out (a BOM component needs a version to be useful)
/// and counted in the metadata note instead.
pub fn build(project: &str, packages: &[Package], audit: &[DepRow], now: OffsetDateTime) -> Value {
    let mut components = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut skipped = 0usize;
    for p in packages {
        let Some(ver) = p.version.as_deref() else {
            skipped += 1;
            continue;
        };
        let Some(purl) = purl(&p.ecosystem, &p.name, ver) else {
            skipped += 1;
            continue;
        };
        if !seen.insert(purl.clone()) {
            continue;
        }
        let mut c = json!({
            "type": "library",
            "bom-ref": purl,
            "name": p.name,
            "version": ver,
            "purl": purl,
            "scope": if p.dev { "optional" } else { "required" },
        });
        if !p.source.is_empty() {
            c["properties"] = json!([
                { "name": "vulnpilot:source-file", "value": p.source },
                { "name": "vulnpilot:version-pinned", "value": p.exact.to_string() },
            ]);
        }
        components.push(c);
    }

    // one vulnerability entry per advisory id, listing every component it affects
    let mut vulns: std::collections::BTreeMap<String, Value> = Default::default();
    for d in audit.iter().filter(|d| !d.outdated && !d.advisory_ids.is_empty()) {
        let Some(purl) = purl(&d.ecosystem, &d.name, &d.version) else { continue };
        for id in &d.advisory_ids {
            let entry = vulns.entry(id.clone()).or_insert_with(|| {
                let source = if id.starts_with("GHSA") { "GitHub Advisory Database" } else if id.starts_with("CVE") { "NVD" } else { "OSV" };
                json!({
                    "id": id,
                    "source": { "name": source },
                    "ratings": [{ "severity": cdx_severity(d.severity), "method": "other" }],
                    "properties": [{ "name": "vulnpilot:known-exploited", "value": d.kev.to_string() }],
                    "affects": [],
                })
            });
            if d.kev {
                entry["properties"] = json!([{ "name": "vulnpilot:known-exploited", "value": "true" }]);
            }
            let mut a = json!({ "ref": purl });
            if let Some(fixed) = &d.fixed_version {
                a["versions"] = json!([{ "version": d.version, "status": "affected" }]);
                entry["recommendation"] = json!(format!("Upgrade to {fixed} or later."));
            }
            if let Some(list) = entry["affects"].as_array_mut() {
                if !list.contains(&a) {
                    list.push(a);
                }
            }
        }
    }

    let stamp = now.format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    let mut bom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": stamp,
            "tools": { "components": [{ "type": "application", "name": "VulnPilot", "version": env!("CARGO_PKG_VERSION") }] },
            "component": { "type": "application", "name": project, "bom-ref": format!("project:{project}") },
        },
        "components": components,
    });
    if skipped > 0 {
        bom["metadata"]["properties"] = json!([{ "name": "vulnpilot:packages-without-pinned-version", "value": skipped.to_string() }]);
    }
    if !vulns.is_empty() {
        bom["vulnerabilities"] = Value::Array(vulns.into_values().collect());
    }
    bom
}

/// Read the project at `path` and build its BOM, attaching what the latest completed audit of the same
/// project found (if `store` has one). Returns the project label and the BOM.
pub fn for_path(path: &std::path::Path, store: Option<&crate::store::Store>) -> anyhow::Result<(String, Value, usize)> {
    let found = crate::deps::discover(path)?;
    let label = crate::pipeline::project_labels(&[path.to_path_buf()]).into_iter().next().unwrap_or_else(|| "project".into());
    let audit = match store {
        Some(s) => s.latest_dependencies(Some(&label)).unwrap_or_default(),
        None => Vec::new(),
    };
    let bom = build(&label, &found.packages, &audit, OffsetDateTime::now_utc());
    let n = bom["components"].as_array().map(Vec::len).unwrap_or(0);
    Ok((label, bom, n))
}

/// CycloneDX BOM of the technologies detected on websites (`stack`): web components, with the CVEs attached to
/// each version as `vulnerabilities`. Components without a version are kept (a name and its proof still help).
pub fn build_sites(reports: &[crate::stack::StackReport], now: OffsetDateTime) -> Value {
    let mut components: Vec<Value> = Vec::new();
    let mut vulns: std::collections::BTreeMap<String, Value> = Default::default();
    for r in reports {
        for t in &r.techs {
            let slug: String = t.name.to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
            let bref = format!("web:{}/{}@{}", r.host, slug, t.version.as_deref().unwrap_or("unknown"));
            let kind = match t.category.as_str() {
                "Operating system" => "operating-system",
                "Web server" | "Edge" | "Cache" | "Hosting" | "DNS" | "Email" => "platform",
                "Framework" | "Front end" | "Language" => "framework",
                "CMS" | "App" | "Commerce" => "application",
                _ => "library",
            };
            let mut props = vec![
                json!({ "name": "vulnpilot:site", "value": r.host }),
                json!({ "name": "vulnpilot:category", "value": t.category }),
                json!({ "name": "vulnpilot:confidence", "value": t.confidence.to_string() }),
                json!({ "name": "vulnpilot:inferred", "value": t.inferred.to_string() }),
            ];
            if let Some(d) = &t.eol {
                props.push(json!({ "name": "vulnpilot:end-of-life", "value": d }));
            }
            for p in t.evidence.iter().take(3) {
                props.push(json!({ "name": "vulnpilot:evidence", "value": format!("{}: {}", p.source, p.detail) }));
            }
            let mut c = json!({ "type": kind, "bom-ref": bref, "name": t.name, "properties": props });
            if let Some(v) = &t.version {
                c["version"] = json!(v);
            }
            components.push(c);
            for cve in &t.cves {
                let e = vulns.entry(cve.id.clone()).or_insert_with(|| json!({
                    "id": cve.id,
                    "source": { "name": "NVD" },
                    "description": cve.summary,
                    "ratings": [{ "severity": cdx_severity(cve.severity), "method": "other" }],
                    "properties": [{ "name": "vulnpilot:known-exploited", "value": cve.kev.to_string() }],
                    "affects": [],
                }));
                if let Some(list) = e["affects"].as_array_mut() {
                    list.push(json!({ "ref": bref }));
                }
            }
        }
    }
    let stamp = now.format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    let mut bom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": stamp,
            "tools": { "components": [{ "type": "application", "name": "VulnPilot", "version": env!("CARGO_PKG_VERSION") }] },
            "component": { "type": "application", "name": "websites", "bom-ref": "project:websites" },
        },
        "components": components,
    });
    if !vulns.is_empty() {
        bom["vulnerabilities"] = Value::Array(vulns.into_values().collect());
    }
    bom
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    fn pkg(eco: &str, name: &str, ver: Option<&str>) -> Package {
        Package { ecosystem: eco.into(), name: name.into(), version: ver.map(Into::into), exact: true, dev: false, source: "lock".into() }
    }
    fn row(eco: &str, name: &str, ver: &str, adv: &[&str], kev: bool) -> DepRow {
        DepRow {
            project: "p".into(), ecosystem: eco.into(), name: name.into(), version: ver.into(), exact: true, vulnerable_range: None,
            fixed_version: Some("9.9.9".into()), advisory_ids: adv.iter().map(|s| s.to_string()).collect(), severity: Severity::High, kev,
            latest_version: None, outdated: false, source_file: "lock".into(), first_seen: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn purls_follow_the_spec_per_ecosystem() {
        assert_eq!(purl(NPM, "lodash", "4.17.15").unwrap(), "pkg:npm/lodash@4.17.15");
        assert_eq!(purl(NPM, "@babel/core", "7.0.0").unwrap(), "pkg:npm/%40babel/core@7.0.0");
        assert_eq!(purl(PYPI, "Django_Rest.Framework", "3.0").unwrap(), "pkg:pypi/django-rest-framework@3.0");
        assert_eq!(purl(CRATES, "serde", "1.0.0").unwrap(), "pkg:cargo/serde@1.0.0");
        assert_eq!(purl(GO, "github.com/gin-gonic/gin", "v1.9.0").unwrap(), "pkg:golang/github.com/gin-gonic/gin@v1.9.0");
        assert_eq!(purl(PACKAGIST, "laravel/framework", "8.12.3").unwrap(), "pkg:composer/laravel/framework@8.12.3");
        assert_eq!(purl(RUBYGEMS, "rails", "7.0.0").unwrap(), "pkg:gem/rails@7.0.0");
        assert!(purl("Haskell", "x", "1").is_none());
    }

    #[test]
    fn bom_lists_components_dedups_and_notes_unpinned() {
        let pk = vec![pkg(NPM, "a", Some("1.0.0")), pkg(NPM, "a", Some("1.0.0")), pkg(NPM, "b", None)];
        let bom = build("proj", &pk, &[], OffsetDateTime::UNIX_EPOCH);
        assert_eq!(bom["bomFormat"], "CycloneDX");
        assert_eq!(bom["specVersion"], "1.5");
        assert_eq!(bom["components"].as_array().unwrap().len(), 1);
        assert_eq!(bom["metadata"]["properties"][0]["value"], "1");
        assert!(bom.get("vulnerabilities").is_none());
    }

    #[test]
    fn site_bom_lists_detected_technologies_with_proof_and_cves() {
        use crate::stack::{CveRef, Proof, StackReport, Tech};
        let t = Tech { name: "Apache httpd".into(), category: "Web server".into(), version: Some("2.4.49".into()), confidence: 90, inferred: false, third_party: false, lifecycle: None,
            evidence: vec![Proof { source: "response header".into(), detail: "Server: Apache/2.4.49".into(), matched: "Apache/2.4.49".into(), confidence: 90 }],
            eol: None, newer_branch: None, product: None, cves: vec![CveRef { id: "CVE-2021-41773".into(), severity: Severity::Critical, summary: "s".into(), kev: true }] };
        let r = StackReport { host: "a.example".into(), techs: vec![t], ..Default::default() };
        let bom = build_sites(&[r], OffsetDateTime::UNIX_EPOCH);
        assert_eq!(bom["components"][0]["type"], "platform");
        assert_eq!(bom["components"][0]["version"], "2.4.49");
        assert_eq!(bom["vulnerabilities"][0]["id"], "CVE-2021-41773");
        assert_eq!(bom["vulnerabilities"][0]["affects"][0]["ref"], bom["components"][0]["bom-ref"]);
    }

    #[test]
    fn audit_rows_become_vulnerabilities_linked_by_purl() {
        let pk = vec![pkg(NPM, "lodash", Some("4.17.15"))];
        let audit = vec![row(NPM, "lodash", "4.17.15", &["CVE-2020-8203", "GHSA-xxxx"], true), row(NPM, "old", "1.0.0", &[], false)];
        let bom = build("proj", &pk, &audit, OffsetDateTime::UNIX_EPOCH);
        let v = bom["vulnerabilities"].as_array().unwrap();
        assert_eq!(v.len(), 2);
        let cve = v.iter().find(|x| x["id"] == "CVE-2020-8203").unwrap();
        assert_eq!(cve["affects"][0]["ref"], "pkg:npm/lodash@4.17.15");
        assert_eq!(cve["ratings"][0]["severity"], "high");
        assert_eq!(cve["properties"][0]["value"], "true");
        assert!(cve["recommendation"].as_str().unwrap().contains("9.9.9"));
    }
}
