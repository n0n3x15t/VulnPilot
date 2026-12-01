//! Latest-version lookups, for the "merely outdated" Info findings. OSV cannot say what is newest, so this
//! asks each ecosystem's public registry. Only the package NAME is sent (a GET by name); versions and
//! project details never leave the machine. A 404 means "not on the public registry" (a private or
//! unpublished package) and is not an error.
//!
//! Endpoints and shapes were checked against the live registries.

use anyhow::{bail, Result};

use crate::deps::{CRATES, GO, NPM, PACKAGIST, PYPI, RUBYGEMS};
use crate::feeds::FeedClient;
use crate::threat::{cmp_ver, parse_version};

fn safe_name(name: &str) -> bool {
    !name.is_empty() && name.len() < 215 && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-@/~+".contains(c)) && !name.contains("..")
}

/// `@scope/name` -> `@scope%2Fname` (what the npm registry expects).
pub fn npm_path(name: &str) -> String {
    name.replace('/', "%2F")
}

/// Go module paths encode capitals as `!` + lowercase.
pub fn go_escape(module: &str) -> String {
    module.chars().flat_map(|c| if c.is_ascii_uppercase() { vec!['!', c.to_ascii_lowercase()] } else { vec![c] }).collect()
}

/// Path inside the crates.io sparse index (`1/a`, `2/ab`, `3/a/abc`, `se/rd/serde`).
pub fn crates_index_path(name: &str) -> String {
    let n = name.to_ascii_lowercase();
    match n.len() {
        1 => format!("1/{n}"),
        2 => format!("2/{n}"),
        3 => format!("3/{}/{n}", &n[..1]),
        _ => format!("{}/{}/{n}", &n[..2], &n[2..4]),
    }
}

fn is_stable(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    !(l.contains('-') || l.contains("dev") || l.contains("alpha") || l.contains("beta") || l.contains("rc") || l.contains("pre"))
}

pub fn parse_npm(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body).ok()?.get("version")?.as_str().map(String::from)
}

pub fn parse_pypi(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body).ok()?.get("info")?.get("version")?.as_str().map(String::from)
}

pub fn parse_rubygems(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body).ok()?.get("version")?.as_str().map(String::from)
}

pub fn parse_go(body: &str) -> Option<String> {
    let v = serde_json::from_str::<serde_json::Value>(body).ok()?.get("Version")?.as_str()?.to_string();
    Some(v.trim_start_matches('v').to_string())
}

/// Newest non-yanked, non-pre-release version in the sparse index (newline-delimited JSON).
pub fn parse_crates_index(body: &str) -> Option<String> {
    body.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v.get("yanked").and_then(|y| y.as_bool()) != Some(true))
        .filter_map(|v| v.get("vers").and_then(|x| x.as_str()).map(String::from))
        .filter(|v| is_stable(v))
        .max_by(|a, b| cmp_ver(&parse_version(a), &parse_version(b)))
}

/// Packagist lists versions newest first; take the first stable one.
pub fn parse_packagist(body: &str, name: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let list = v.get("packages")?.get(name).or_else(|| v.get("packages")?.get(name.to_ascii_lowercase()))?.as_array()?;
    list.iter()
        .filter_map(|e| e.get("version").and_then(|x| x.as_str()))
        .map(|s| s.trim_start_matches('v'))
        .find(|s| is_stable(s) && s.starts_with(|c: char| c.is_ascii_digit()))
        .map(String::from)
}

/// Latest stable version from the public registry, or `None` if the registry has never heard of it.
pub async fn latest_version(feeds: &FeedClient, eco: &str, name: &str) -> Result<Option<String>> {
    if !safe_name(name) {
        return Ok(None); // not a name a public registry could hold; never put it in a URL
    }
    let r = &feeds.config.registries;
    let base = |b: &str| b.trim_end_matches('/').to_string();
    let url = match eco {
        NPM => format!("{}/{}/latest", base(&r.npm), npm_path(name)),
        PYPI => format!("{}/pypi/{name}/json", base(&r.pypi)),
        CRATES => format!("{}/{}", base(&r.crates_index), crates_index_path(name)),
        GO => format!("{}/{}/@latest", base(&r.go_proxy), go_escape(name)),
        RUBYGEMS => format!("{}/api/v1/gems/{name}.json", base(&r.rubygems)),
        PACKAGIST => format!("{}/p2/{name}.json", base(&r.packagist)),
        other => bail!("no registry known for ecosystem {other}"),
    };
    let resp = feeds.get(&url, "registry").await?;
    match resp.status {
        404 | 410 => return Ok(None),
        200 => {}
        s => bail!("registry returned HTTP {s}"),
    }
    let body = resp.text();
    Ok(match eco {
        NPM => parse_npm(&body),
        PYPI => parse_pypi(&body),
        CRATES => parse_crates_index(&body),
        GO => parse_go(&body),
        RUBYGEMS => parse_rubygems(&body),
        _ => parse_packagist(&body, name),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_encodings_match_what_the_registries_expect() {
        assert_eq!(npm_path("@babel/core"), "@babel%2Fcore");
        assert_eq!(npm_path("lodash"), "lodash");
        assert_eq!(go_escape("github.com/BurntSushi/toml"), "github.com/!burnt!sushi/toml");
        assert_eq!(crates_index_path("serde"), "se/rd/serde");
        assert_eq!(crates_index_path("fnv"), "3/f/fnv");
        assert_eq!(crates_index_path("ab"), "2/ab");
        assert_eq!(crates_index_path("a"), "1/a");
        assert_eq!(crates_index_path("Serde_Json"), "se/rd/serde_json");
    }

    #[test]
    fn name_guard() {
        assert!(safe_name("@scope/name") && safe_name("github.com/A/b") && safe_name("Django"));
        for bad in ["", "../etc/passwd", "a b", "x?y=1", "a\nb", "a#b"] {
            assert!(!safe_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn parses_each_registry_shape_seen_live() {
        assert_eq!(parse_npm(r#"{"name":"lodash","version":"4.18.1"}"#).as_deref(), Some("4.18.1"));
        assert_eq!(parse_pypi(r#"{"info":{"version":"6.1.3"},"releases":{}}"#).as_deref(), Some("6.1.3"));
        assert_eq!(parse_rubygems(r#"{"name":"rack","version":"3.2.9"}"#).as_deref(), Some("3.2.9"));
        assert_eq!(parse_go(r#"{"Version":"v0.44.0","Time":"2026-11-09T16:29:39Z"}"#).as_deref(), Some("0.44.0"));
        assert_eq!(parse_npm("<html>"), None);
    }

    #[test]
    fn crates_index_takes_the_newest_stable_unyanked_release() {
        let idx = "{\"name\":\"x\",\"vers\":\"1.0.0\",\"yanked\":false}\n{\"name\":\"x\",\"vers\":\"1.10.0\",\"yanked\":false}\n{\"name\":\"x\",\"vers\":\"1.9.0\",\"yanked\":false}\n{\"name\":\"x\",\"vers\":\"2.0.0\",\"yanked\":true}\n{\"name\":\"x\",\"vers\":\"3.0.0-beta.1\",\"yanked\":false}\n";
        assert_eq!(parse_crates_index(idx).as_deref(), Some("1.10.0"), "numeric compare (1.10 > 1.9), skipping yanked and pre-releases");
        assert_eq!(parse_crates_index("{\"vers\":\"1.0.0-rc1\"}"), None);
    }

    #[test]
    fn packagist_skips_dev_and_prerelease_versions() {
        let body = r#"{"packages":{"monolog/monolog":[{"version":"dev-main"},{"version":"4.0.0-beta1"},{"version":"v3.13.0"},{"version":"3.12.1"}]}}"#;
        assert_eq!(parse_packagist(body, "monolog/monolog").as_deref(), Some("3.13.0"));
        assert_eq!(parse_packagist(body, "other/pkg"), None);
    }
}
