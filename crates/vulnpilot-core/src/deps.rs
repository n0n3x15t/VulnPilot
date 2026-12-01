//! Reading YOUR project files to learn which packages you run. No network, no target host.
//!
//! Lockfiles give exact versions. Where a directory has only a manifest, the declared range is reduced to
//! its lowest allowed version and the package is marked `exact: false`, so findings say "this is a range".
//!
//! Lockfiles: package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, poetry.lock, Pipfile.lock,
//! Cargo.lock, go.sum, Gemfile.lock, composer.lock; requirements*.txt (pins with `==` are exact).
//! Manifests (fallback): package.json, pyproject.toml, Cargo.toml, go.mod, Gemfile, composer.json.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use anyhow::{anyhow, bail, Context, Result};
use regex::Regex;

pub const NPM: &str = "npm";
pub const PYPI: &str = "PyPI";
pub const CRATES: &str = "crates.io";
pub const GO: &str = "Go";
pub const RUBYGEMS: &str = "RubyGems";
pub const PACKAGIST: &str = "Packagist";

const MAX_DEPTH: usize = 8;
const MAX_FILES: usize = 500;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &[
    "node_modules", ".git", "target", "vendor", ".venv", "venv", "env", ".tox", "site-packages", "__pycache__", "dist", "build", ".cache", ".next", "Pods", ".gradle",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Package {
    pub ecosystem: String,
    pub name: String,
    /// The version to check. `None`: the file names the package but pins no usable version.
    pub version: Option<String>,
    /// `true` for lockfile versions, `false` when reduced from a declared range.
    pub exact: bool,
    pub dev: bool,
    /// File it came from, relative to the audited path.
    pub source: String,
}

fn pkg(eco: &str, name: &str, version: Option<String>, exact: bool, dev: bool) -> Package {
    Package { ecosystem: eco.into(), name: name.into(), version, exact, dev, source: String::new() }
}

// ---- range handling -----------------------------------------------------------------------------------

static NUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+(?:\.\d+)*").unwrap());

/// Lowest version a constraint allows, and whether the constraint pins exactly that version.
/// `^1.2.3` -> (`1.2.3`, false); `1.2.3`/`==1.2.3` -> (`1.2.3`, true); `<2` -> None; `>=1,<2` -> (`1`, false).
pub fn lower_bound(constraint: &str) -> Option<(String, bool)> {
    let first_alt = constraint.split("||").next()?.trim();
    let mut clauses: Vec<&str> = Vec::new();
    for part in first_alt.split(',') {
        // `>=1.0 <2.0` (npm style) uses spaces between clauses
        let mut cur = String::new();
        let _ = &mut cur;
        clauses.extend(part.split_whitespace().collect::<Vec<_>>());
    }
    // re-join operator-only tokens with the version that follows (`>= 1.0` -> `>=1.0`)
    let mut joined: Vec<String> = Vec::new();
    let mut i = 0;
    while i < clauses.len() {
        let c = clauses[i];
        if c.chars().all(|ch| "<>=~^!".contains(ch)) && i + 1 < clauses.len() {
            joined.push(format!("{c}{}", clauses[i + 1]));
            i += 2;
        } else {
            joined.push(c.to_string());
            i += 1;
        }
    }
    for c in joined {
        let c = c.trim().trim_start_matches('v');
        if c.is_empty() || c.starts_with('<') || c.starts_with('!') {
            continue;
        }
        if let Some(m) = NUM.find(c.trim_start_matches(['^', '~', '>', '=', 'v'])) {
            let bare = c.trim_start_matches('v');
            let exact = (bare == m.as_str() || bare.strip_prefix("==") == Some(m.as_str()) || bare.strip_prefix('=') == Some(m.as_str()))
                && !c.contains('*')
                && !c.contains('x');
            return Some((m.as_str().to_string(), exact));
        }
    }
    None
}

/// `1` -> `1.0.0` for ecosystems that expect full semver.
fn pad_semver(v: &str) -> String {
    let mut parts: Vec<&str> = v.split('.').collect();
    while parts.len() < 3 {
        parts.push("0");
    }
    parts.join(".")
}

fn ranged(eco: &str, name: &str, constraint: &str, dev: bool) -> Package {
    match lower_bound(constraint) {
        Some((v, exact)) => {
            let v = if eco == NPM || eco == CRATES { pad_semver(&v) } else { v };
            pkg(eco, name, Some(v), exact && false, dev)
        }
        None => pkg(eco, name, None, false, dev),
    }
}

// ---- lockfiles ----------------------------------------------------------------------------------------

pub fn parse_package_lock(text: &str) -> Result<Vec<Package>> {
    let v: serde_json::Value = serde_json::from_str(text).context("package-lock.json is not valid JSON")?;
    let mut out = Vec::new();
    if let Some(pkgs) = v.get("packages").and_then(|p| p.as_object()) {
        for (key, p) in pkgs {
            if key.is_empty() || p.get("link").and_then(|l| l.as_bool()) == Some(true) {
                continue;
            }
            let name = p.get("name").and_then(|n| n.as_str()).map(String::from).or_else(|| key.rsplit_once("node_modules/").map(|(_, n)| n.to_string()));
            let (Some(name), Some(ver)) = (name, p.get("version").and_then(|x| x.as_str())) else { continue };
            if ver.starts_with(|c: char| c.is_ascii_digit()) {
                out.push(pkg(NPM, &name, Some(ver.into()), true, p.get("dev").and_then(|d| d.as_bool()).unwrap_or(false)));
            }
        }
    } else if let Some(deps) = v.get("dependencies").and_then(|d| d.as_object()) {
        fn walk(deps: &serde_json::Map<String, serde_json::Value>, out: &mut Vec<Package>) {
            for (name, d) in deps {
                if let Some(ver) = d.get("version").and_then(|x| x.as_str()).filter(|v| v.starts_with(|c: char| c.is_ascii_digit())) {
                    out.push(pkg(NPM, name, Some(ver.into()), true, d.get("dev").and_then(|x| x.as_bool()).unwrap_or(false)));
                }
                if let Some(sub) = d.get("dependencies").and_then(|x| x.as_object()) {
                    walk(sub, out);
                }
            }
        }
        walk(deps, &mut out);
    } else {
        bail!("package-lock.json has neither `packages` nor `dependencies`");
    }
    Ok(out)
}

pub fn parse_yarn_lock(text: &str) -> Result<Vec<Package>> {
    let mut out = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut skip = false;
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') && line.trim_end().ends_with(':') {
            names.clear();
            skip = line.starts_with("__metadata");
            let header = line.trim_end().trim_end_matches(':');
            for spec in header.split(',') {
                let spec = spec.trim().trim_matches('"');
                if ["@workspace:", "@file:", "@link:", "@portal:", "@patch:", "@git", "@github:"].iter().any(|m| spec.contains(m)) {
                    skip = true;
                }
                if let Some(at) = spec.rfind('@').filter(|&i| i > 0) {
                    let n = spec[..at].to_string();
                    // `name@npm:other@1` style aliases confuse a last-@ split: leave them out
                    if (!n.contains('@') || n.starts_with('@') && n.matches('@').count() == 1) && !names.contains(&n) {
                        names.push(n);
                    }
                }
            }
        } else if !skip {
            let t = line.trim();
            let ver = t.strip_prefix("version ").or_else(|| t.strip_prefix("version:"));
            if let Some(v) = ver {
                let v = v.trim().trim_matches('"');
                if v.starts_with(|c: char| c.is_ascii_digit()) {
                    for n in &names {
                        out.push(pkg(NPM, n, Some(v.into()), true, false));
                    }
                }
                names.clear();
            }
        }
    }
    Ok(out)
}

pub fn parse_pnpm_lock(text: &str) -> Result<Vec<Package>> {
    let v: serde_yaml::Value = serde_yaml::from_str(text).context("pnpm-lock.yaml is not valid YAML")?;
    let packages = v.get("packages").and_then(|p| p.as_mapping()).ok_or_else(|| anyhow!("pnpm-lock.yaml has no `packages`"))?;
    let mut set = BTreeSet::new();
    for (k, _) in packages {
        let Some(key) = k.as_str() else { continue };
        let key = key.trim_start_matches('/');
        let key = key.split('(').next().unwrap_or(key); // peer-dependency suffix
        // v5 keys are `name/version[_peers]` (the tail after the last `/` is a version);
        // v6/v9 keys are `name@version`, where a scoped name also contains a `/`.
        let tail_start = key.rfind('/').map(|i| i + 1).unwrap_or(0);
        let (name, ver) = if key[tail_start..].starts_with(|c: char| c.is_ascii_digit()) && tail_start > 0 {
            (&key[..tail_start - 1], key[tail_start..].split('_').next().unwrap_or(""))
        } else if let Some(at) = key.rfind('@').filter(|&i| i > 0) {
            (&key[..at], &key[at + 1..])
        } else {
            continue;
        };
        if ver.starts_with(|c: char| c.is_ascii_digit()) {
            set.insert((name.to_string(), ver.to_string()));
        }
    }
    Ok(set.into_iter().map(|(n, v)| pkg(NPM, &n, Some(v), true, false)).collect())
}

static REQ_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*(.*)$").unwrap());

/// One PEP 508-ish requirement (`requests[security]>=2.0,<3 ; python_version>'3'`).
fn parse_requirement(spec: &str, dev: bool) -> Option<Package> {
    let spec = spec.split(';').next()?.trim();
    let c = REQ_NAME.captures(spec)?;
    let (name, rest) = (&c[1], c[2].trim());
    if rest.is_empty() {
        return Some(pkg(PYPI, name, None, false, dev));
    }
    if let Some(v) = rest.strip_prefix("==").map(str::trim).filter(|v| !v.contains('*') && !v.contains(',') && v.starts_with(|c: char| c.is_ascii_digit())) {
        return Some(pkg(PYPI, name, Some(v.to_string()), true, dev));
    }
    Some(match lower_bound(rest) {
        Some((v, _)) => pkg(PYPI, name, Some(v), false, dev),
        None => pkg(PYPI, name, None, false, dev),
    })
}

pub fn parse_requirements(text: &str) -> Result<Vec<Package>> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.split(" #").next().unwrap_or("").split(" --hash").next().unwrap_or("").trim().trim_end_matches('\\').trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('-') || line.contains("://") || line.starts_with('.') || line.starts_with('/') {
            continue;
        }
        if let Some(p) = parse_requirement(line, false) {
            out.push(p);
        }
    }
    Ok(out)
}

pub fn parse_poetry_lock(text: &str) -> Result<Vec<Package>> {
    let v: toml::Value = toml::from_str(text).context("poetry.lock is not valid TOML")?;
    let pkgs = v.get("package").and_then(|p| p.as_array()).ok_or_else(|| anyhow!("poetry.lock has no [[package]]"))?;
    let mut out = Vec::new();
    for p in pkgs {
        let (Some(n), Some(ver)) = (p.get("name").and_then(|x| x.as_str()), p.get("version").and_then(|x| x.as_str())) else { continue };
        let vcs = p.get("source").and_then(|s| s.get("type")).and_then(|t| t.as_str()).is_some_and(|t| t != "legacy");
        if !vcs {
            out.push(pkg(PYPI, n, Some(ver.into()), true, p.get("category").and_then(|c| c.as_str()) == Some("dev")));
        }
    }
    Ok(out)
}

pub fn parse_pipfile_lock(text: &str) -> Result<Vec<Package>> {
    let v: serde_json::Value = serde_json::from_str(text).context("Pipfile.lock is not valid JSON")?;
    let mut out = Vec::new();
    for (section, dev) in [("default", false), ("develop", true)] {
        if let Some(m) = v.get(section).and_then(|d| d.as_object()) {
            for (name, d) in m {
                if let Some(ver) = d.get("version").and_then(|x| x.as_str()).map(|s| s.trim_start_matches("==")) {
                    if ver.starts_with(|c: char| c.is_ascii_digit()) {
                        out.push(pkg(PYPI, name, Some(ver.into()), true, dev));
                    }
                }
            }
        }
    }
    Ok(out)
}

pub fn parse_cargo_lock(text: &str) -> Result<Vec<Package>> {
    let v: toml::Value = toml::from_str(text).context("Cargo.lock is not valid TOML")?;
    let pkgs = v.get("package").and_then(|p| p.as_array()).ok_or_else(|| anyhow!("Cargo.lock has no [[package]]"))?;
    let mut out = Vec::new();
    for p in pkgs {
        // only registry crates: workspace members have no `source`, git/path deps are not on crates.io
        let registry = p.get("source").and_then(|s| s.as_str()).is_some_and(|s| s.starts_with("registry+"));
        if let (true, Some(n), Some(ver)) = (registry, p.get("name").and_then(|x| x.as_str()), p.get("version").and_then(|x| x.as_str())) {
            out.push(pkg(CRATES, n, Some(ver.into()), true, false));
        }
    }
    Ok(out)
}

pub fn parse_go_sum(text: &str) -> Result<Vec<Package>> {
    let (mut used, mut modonly) = (BTreeSet::new(), BTreeSet::new());
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(m), Some(v)) = (it.next(), it.next()) else { continue };
        let (v, is_mod) = match v.strip_suffix("/go.mod") {
            Some(x) => (x, true),
            None => (v, false),
        };
        let v = v.trim_start_matches('v').split("+incompatible").next().unwrap_or(v).to_string();
        if is_mod { modonly.insert((m.to_string(), v)); } else { used.insert((m.to_string(), v)); }
    }
    // entries without `/go.mod` are modules whose code is actually built; go.mod-only lines are just graph edges
    let chosen = if used.is_empty() { modonly } else { used };
    Ok(chosen.into_iter().map(|(m, v)| pkg(GO, &m, Some(v), true, false)).collect())
}

static GEM_SPEC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^ {4}([A-Za-z0-9_.\-]+) \(([^)]+)\)\s*$").unwrap());

pub fn parse_gemfile_lock(text: &str) -> Result<Vec<Package>> {
    let mut out = Vec::new();
    let (mut section, mut in_specs) = (String::new(), false);
    for line in text.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            section = line.trim().to_string();
            in_specs = false;
        } else if line.trim() == "specs:" {
            in_specs = true;
        } else if section == "GEM" && in_specs {
            if let Some(c) = GEM_SPEC.captures(line) {
                let ver = c[2].split('-').next().unwrap_or(&c[2]).to_string(); // drop platform suffix
                out.push(pkg(RUBYGEMS, &c[1], Some(ver), true, false));
            }
        }
    }
    Ok(out)
}

pub fn parse_composer_lock(text: &str) -> Result<Vec<Package>> {
    let v: serde_json::Value = serde_json::from_str(text).context("composer.lock is not valid JSON")?;
    let mut out = Vec::new();
    for (key, dev) in [("packages", false), ("packages-dev", true)] {
        for p in v.get(key).and_then(|x| x.as_array()).into_iter().flatten() {
            let (Some(n), Some(ver)) = (p.get("name").and_then(|x| x.as_str()), p.get("version").and_then(|x| x.as_str())) else { continue };
            let ver = ver.trim_start_matches('v');
            if ver.starts_with(|c: char| c.is_ascii_digit()) {
                out.push(pkg(PACKAGIST, n, Some(ver.into()), true, dev));
            }
        }
    }
    Ok(out)
}

// ---- manifests (fallback) -----------------------------------------------------------------------------

pub fn parse_package_json(text: &str) -> Result<Vec<Package>> {
    let v: serde_json::Value = serde_json::from_str(text).context("package.json is not valid JSON")?;
    let mut out = Vec::new();
    for (key, dev) in [("dependencies", false), ("devDependencies", true), ("optionalDependencies", false)] {
        for (name, c) in v.get(key).and_then(|d| d.as_object()).into_iter().flatten() {
            let Some(c) = c.as_str() else { continue };
            let (name, c) = match c.strip_prefix("npm:").and_then(|a| a.rfind('@').map(|i| (a[..i].to_string(), a[i + 1..].to_string()))) {
                Some((n, r)) => (n, r),
                None => (name.clone(), c.to_string()),
            };
            if c.contains(':') || c.contains('/') || c == "*" || c == "latest" || c.is_empty() {
                continue; // git, file, workspace, url, or "anything"
            }
            out.push(ranged(NPM, &name, &c, dev));
        }
    }
    Ok(out)
}

fn toml_dep_tables(v: &toml::Value) -> Vec<(&toml::map::Map<String, toml::Value>, bool)> {
    fn collect<'a>(t: &'a toml::Value, out: &mut Vec<(&'a toml::map::Map<String, toml::Value>, bool)>) {
        for (k, dev) in [("dependencies", false), ("dev-dependencies", true), ("build-dependencies", false)] {
            if let Some(m) = t.get(k).and_then(|x| x.as_table()) {
                out.push((m, dev));
            }
        }
    }
    let mut out = Vec::new();
    collect(v, &mut out);
    if let Some(m) = v.get("workspace").and_then(|w| w.get("dependencies")).and_then(|x| x.as_table()) {
        out.push((m, false));
    }
    if let Some(targets) = v.get("target").and_then(|t| t.as_table()) {
        for t in targets.values() {
            collect(t, &mut out);
        }
    }
    out
}

pub fn parse_cargo_toml(text: &str) -> Result<Vec<Package>> {
    let v: toml::Value = toml::from_str(text).context("Cargo.toml is not valid TOML")?;
    let mut out = Vec::new();
    for (table, dev) in toml_dep_tables(&v) {
        for (name, d) in table {
            let (req, real) = match d {
                toml::Value::String(s) => (Some(s.as_str()), name.as_str()),
                toml::Value::Table(t) => {
                    if t.contains_key("path") || t.contains_key("git") || t.get("workspace").and_then(|w| w.as_bool()) == Some(true) {
                        continue;
                    }
                    (t.get("version").and_then(|x| x.as_str()), t.get("package").and_then(|x| x.as_str()).unwrap_or(name))
                }
                _ => continue,
            };
            if let Some(req) = req {
                out.push(ranged(CRATES, real, req, dev));
            }
        }
    }
    Ok(out)
}

pub fn parse_pyproject(text: &str) -> Result<Vec<Package>> {
    let v: toml::Value = toml::from_str(text).context("pyproject.toml is not valid TOML")?;
    let mut out = Vec::new();
    if let Some(deps) = v.get("project").and_then(|p| p.get("dependencies")).and_then(|d| d.as_array()) {
        out.extend(deps.iter().filter_map(|d| d.as_str()).filter_map(|s| parse_requirement(s, false)));
    }
    if let Some(opt) = v.get("project").and_then(|p| p.get("optional-dependencies")).and_then(|d| d.as_table()) {
        for list in opt.values().filter_map(|l| l.as_array()) {
            out.extend(list.iter().filter_map(|d| d.as_str()).filter_map(|s| parse_requirement(s, true)));
        }
    }
    for (path, dev) in [("dependencies", false), ("dev-dependencies", true)] {
        if let Some(t) = v.get("tool").and_then(|t| t.get("poetry")).and_then(|p| p.get(path)).and_then(|d| d.as_table()) {
            for (name, d) in t {
                if name == "python" {
                    continue;
                }
                let req = match d {
                    toml::Value::String(s) => Some(s.as_str()),
                    toml::Value::Table(t) if !t.contains_key("path") && !t.contains_key("git") => t.get("version").and_then(|x| x.as_str()),
                    _ => None,
                };
                if let Some(r) = req {
                    out.push(ranged(PYPI, name, r, dev));
                }
            }
        }
    }
    Ok(out)
}

pub fn parse_composer_json(text: &str) -> Result<Vec<Package>> {
    let v: serde_json::Value = serde_json::from_str(text).context("composer.json is not valid JSON")?;
    let mut out = Vec::new();
    for (key, dev) in [("require", false), ("require-dev", true)] {
        for (name, c) in v.get(key).and_then(|d| d.as_object()).into_iter().flatten() {
            if !name.contains('/') {
                continue; // php, ext-*, lib-*
            }
            if let Some(c) = c.as_str().filter(|c| !c.starts_with("dev-") && !c.contains("@dev")) {
                out.push(ranged(PACKAGIST, name, c, dev));
            }
        }
    }
    Ok(out)
}

pub fn parse_go_mod(text: &str) -> Result<Vec<Package>> {
    let mut out = Vec::new();
    let mut in_block = false;
    for raw in text.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        let spec = if in_block {
            if line == ")" {
                in_block = false;
                continue;
            }
            line
        } else if line == "require (" {
            in_block = true;
            continue;
        } else if let Some(rest) = line.strip_prefix("require ") {
            rest.trim()
        } else {
            continue;
        };
        let mut it = spec.split_whitespace();
        if let (Some(m), Some(v)) = (it.next(), it.next()) {
            let v = v.trim_start_matches('v').split("+incompatible").next().unwrap_or(v);
            if v.starts_with(|c: char| c.is_ascii_digit()) {
                // go.mod versions are the MINIMUM Go will use, so this is a floor, not what is built
                out.push(pkg(GO, m, Some(v.to_string()), false, false));
            }
        }
    }
    Ok(out)
}

static GEM_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^\s*gem\s+['"]([^'"]+)['"]\s*(.*)$"#).unwrap());
static QUOTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"['"]([^'"]+)['"]"#).unwrap());

pub fn parse_gemfile(text: &str) -> Result<Vec<Package>> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(c) = GEM_LINE.captures(line.split(" #").next().unwrap_or(line)) else { continue };
        let rest = c[2].trim_start_matches(',').trim();
        if rest.contains("git:") || rest.contains("github:") || rest.contains("path:") {
            continue;
        }
        let constraint = QUOTED.captures_iter(rest).map(|q| q[1].to_string()).find(|s| s.starts_with(|ch: char| ch.is_ascii_digit() || "<>=~!".contains(ch)));
        out.push(match constraint.and_then(|k| lower_bound(&k)) {
            Some((v, _)) => pkg(RUBYGEMS, &c[1], Some(v), false, false),
            None => pkg(RUBYGEMS, &c[1], None, false, false),
        });
    }
    Ok(out)
}

// ---- discovery ----------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Lock,
    /// A requirements file is both: pins are exact, the rest are ranges.
    Pins,
    Manifest,
}

type Parser = fn(&str) -> Result<Vec<Package>>;

fn classify(file: &str) -> Option<(&'static str, Kind, Parser)> {
    Some(match file {
        "package-lock.json" | "npm-shrinkwrap.json" => (NPM, Kind::Lock, parse_package_lock as Parser),
        "yarn.lock" => (NPM, Kind::Lock, parse_yarn_lock),
        "pnpm-lock.yaml" => (NPM, Kind::Lock, parse_pnpm_lock),
        "package.json" => (NPM, Kind::Manifest, parse_package_json),
        "poetry.lock" => (PYPI, Kind::Lock, parse_poetry_lock),
        "Pipfile.lock" => (PYPI, Kind::Lock, parse_pipfile_lock),
        "pyproject.toml" => (PYPI, Kind::Manifest, parse_pyproject),
        "Cargo.lock" => (CRATES, Kind::Lock, parse_cargo_lock),
        "Cargo.toml" => (CRATES, Kind::Manifest, parse_cargo_toml),
        "go.sum" => (GO, Kind::Lock, parse_go_sum),
        "go.mod" => (GO, Kind::Manifest, parse_go_mod),
        "Gemfile.lock" => (RUBYGEMS, Kind::Lock, parse_gemfile_lock),
        "Gemfile" => (RUBYGEMS, Kind::Manifest, parse_gemfile),
        "composer.lock" => (PACKAGIST, Kind::Lock, parse_composer_lock),
        "composer.json" => (PACKAGIST, Kind::Manifest, parse_composer_json),
        f if f.starts_with("requirements") && f.ends_with(".txt") => (PYPI, Kind::Pins, parse_requirements as Parser),
        _ => return None,
    })
}

#[derive(Debug, Default)]
pub struct Discovered {
    pub packages: Vec<Package>,
    /// Files that were read (relative paths).
    pub files: Vec<String>,
    /// Human-readable caveats (ranges instead of pins, unreadable files, skipped limits).
    pub notes: Vec<String>,
    /// Packages named in a file but with no usable version.
    pub unresolved: Vec<Package>,
}

pub fn discover(root: &Path) -> Result<Discovered> {
    let root = root.canonicalize().with_context(|| format!("cannot read {}", root.display()))?;
    if !root.is_dir() {
        bail!("{} is not a directory", root.display());
    }
    let mut d = Discovered::default();
    // (dir, depth, ecosystems already covered by a lockfile in an ancestor directory)
    let mut stack: Vec<(PathBuf, usize, BTreeSet<&'static str>)> = vec![(root.clone(), 0, BTreeSet::new())];
    let mut files_read = 0usize;

    while let Some((dir, depth, covered)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            d.notes.push(format!("could not read directory {}", rel(&root, &dir)));
            continue;
        };
        let mut names: Vec<(String, PathBuf, bool)> = Vec::new();
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue; // never follow links out of the audited tree
            }
            names.push((e.file_name().to_string_lossy().into_owned(), e.path(), ft.is_dir()));
        }
        names.sort();

        // which ecosystems this directory locks
        let mut found: Vec<(String, PathBuf, &'static str, Kind, Parser)> = Vec::new();
        for (n, p, is_dir) in &names {
            if !is_dir {
                if let Some((eco, kind, parser)) = classify(n) {
                    found.push((n.clone(), p.clone(), eco, kind, parser));
                }
            }
        }
        let locked_here: BTreeSet<&'static str> = found.iter().filter(|f| f.3 == Kind::Lock || (f.3 == Kind::Pins)).map(|f| f.2).collect();
        let mut covered_below = covered.clone();
        covered_below.extend(locked_here.iter().copied());

        for (name, path, eco, kind, parser) in found {
            // manifest fallback only when nothing in this directory or above already locks the ecosystem
            if kind == Kind::Manifest && (locked_here.contains(eco) || covered.contains(eco)) {
                continue;
            }
            if files_read >= MAX_FILES {
                d.notes.push(format!("stopped after reading {MAX_FILES} dependency files"));
                break;
            }
            if std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) > MAX_FILE_BYTES {
                d.notes.push(format!("{} is too large to read, skipped", rel(&root, &path)));
                continue;
            }
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => {
                    d.notes.push(format!("could not read {}: {e}", rel(&root, &path)));
                    continue;
                }
            };
            let source = rel(&root, &path);
            match parser(&text) {
                Ok(pkgs) => {
                    files_read += 1;
                    d.files.push(source.clone());
                    if kind == Kind::Manifest {
                        d.notes.push(format!("{source}: no lockfile found, so versions are ranges. The lowest allowed version was checked; commit a lockfile for exact results."));
                    }
                    for mut p in pkgs {
                        p.source = source.clone();
                        if p.version.is_some() { d.packages.push(p) } else { d.unresolved.push(p) }
                    }
                }
                Err(e) => d.notes.push(format!("could not parse {source}: {e:#}")),
            }
            let _ = name;
        }

        if depth < MAX_DEPTH {
            for (n, p, is_dir) in names {
                if is_dir && !SKIP_DIRS.contains(&n.as_str()) && !n.starts_with(".git") {
                    stack.push((p, depth + 1, covered_below.clone()));
                }
            }
        } else if names.iter().any(|(_, _, is_dir)| *is_dir) {
            d.notes.push(format!("directories below depth {MAX_DEPTH} were not searched ({})", rel(&root, &dir)));
        }
    }

    // One row per package version; remember every file that named it.
    let mut merged: BTreeMap<(String, String, String), Package> = BTreeMap::new();
    for p in std::mem::take(&mut d.packages) {
        let key = (p.ecosystem.clone(), p.name.clone(), p.version.clone().unwrap_or_default());
        merged
            .entry(key)
            .and_modify(|m| {
                m.exact |= p.exact;
                m.dev &= p.dev;
                if !m.source.split(", ").any(|s| s == p.source) {
                    m.source = format!("{}, {}", m.source, p.source);
                }
            })
            .or_insert(p);
    }
    d.packages = merged.into_values().collect();
    d.files.sort();
    d.unresolved.sort();
    d.unresolved.dedup_by(|a, b| a.ecosystem == b.ecosystem && a.name == b.name);
    Ok(d)
}

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).map(|r| r.to_string_lossy().into_owned()).ok().filter(|s| !s.is_empty()).unwrap_or_else(|| ".".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(p: &[Package]) -> Vec<(String, String)> {
        let mut v: Vec<_> = p.iter().map(|p| (p.name.clone(), p.version.clone().unwrap_or_default())).collect();
        v.sort();
        v
    }
    fn n(a: &str, b: &str) -> (String, String) {
        (a.to_string(), b.to_string())
    }

    #[test]
    fn range_reduction() {
        let lb = |s: &str| lower_bound(s);
        assert_eq!(lb("^1.2.3"), Some(("1.2.3".into(), false)));
        assert_eq!(lb("~1.2"), Some(("1.2".into(), false)));
        assert_eq!(lb("1.2.3"), Some(("1.2.3".into(), true)));
        assert_eq!(lb("==1.2.3"), Some(("1.2.3".into(), true)));
        assert_eq!(lb(">=1.0,<2.0"), Some(("1.0".into(), false)));
        assert_eq!(lb("<2.0,>=1.0"), Some(("1.0".into(), false)));
        assert_eq!(lb(">=1.0 <2.0"), Some(("1.0".into(), false)));
        assert_eq!(lb(">= 1.0"), Some(("1.0".into(), false)));
        assert_eq!(lb("1.x"), Some(("1".into(), false)));
        assert_eq!(lb("^1.0 || ^2.0"), Some(("1.0".into(), false)), "first alternative");
        assert_eq!(lb("<2"), None);
        assert_eq!(lb("*"), None);
        assert_eq!(lb("~> 1.2"), Some(("1.2".into(), false)));
    }

    #[test]
    fn package_lock_v3_and_v1() {
        let v3 = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.15"},
            "node_modules/a/node_modules/@scope/b":{"version":"1.0.0","dev":true},"node_modules/linked":{"link":true},
            "node_modules/git":{"version":"git+https://x"},"node_modules/alias":{"name":"real","version":"2.0.0"}}}"#;
        let p = parse_package_lock(v3).unwrap();
        assert_eq!(names(&p), vec![n("@scope/b", "1.0.0"), n("lodash", "4.17.15"), n("real", "2.0.0")]);
        assert!(p.iter().find(|x| x.name == "@scope/b").unwrap().dev);
        assert!(p.iter().all(|x| x.exact));
        let v1 = r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}"#;
        assert_eq!(names(&parse_package_lock(v1).unwrap()), vec![n("a", "1.0.0"), n("b", "2.0.0")]);
        assert!(parse_package_lock("{}").is_err());
    }

    #[test]
    fn yarn_v1_and_berry() {
        let v1 = "# yarn lockfile v1\n\n\"@babel/code-frame@^7.0.0\", \"@babel/code-frame@^7.10.4\":\n  version \"7.12.13\"\n  resolved \"x\"\n\nlodash@^4.17.0, lodash@~4.17.15:\n  version \"4.17.15\"\n";
        assert_eq!(names(&parse_yarn_lock(v1).unwrap()), vec![n("@babel/code-frame", "7.12.13"), n("lodash", "4.17.15")]);
        let berry = "__metadata:\n  version: 6\n\n\"lodash@npm:^4.17.0\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n";
        assert_eq!(names(&parse_yarn_lock(berry).unwrap()), vec![n("lodash", "4.17.21")]);
    }

    #[test]
    fn pnpm_all_key_styles() {
        let y = "lockfileVersion: '6.0'\npackages:\n  /lodash@4.17.15:\n    resolution: {}\n  /@babel/core@7.20.0(supports-color@5.5.0):\n    x: 1\n  lodash@4.17.21:\n    x: 1\n  /old/1.2.3_peer@4:\n    x: 1\n";
        assert_eq!(names(&parse_pnpm_lock(y).unwrap()), vec![n("@babel/core", "7.20.0"), n("lodash", "4.17.15"), n("lodash", "4.17.21"), n("old", "1.2.3")]);
    }

    #[test]
    fn requirements_pins_ranges_and_noise() {
        let r = "# c\nDjango==2.2.0  # pinned\nrequests>=2.20,<3\nflask[async]~=2.0\nnumpy\n-r other.txt\n-e .\ngit+https://x/y.git\nuvicorn==0.20.*\npkg==1.0 --hash=sha256:abc\nwin32 ; sys_platform=='win32'\n";
        let p = parse_requirements(r).unwrap();
        let get = |n: &str| p.iter().find(|x| x.name == n).unwrap();
        assert_eq!((get("Django").version.as_deref(), get("Django").exact), (Some("2.2.0"), true));
        assert_eq!((get("requests").version.as_deref(), get("requests").exact), (Some("2.20"), false));
        assert_eq!(get("flask").version.as_deref(), Some("2.0"));
        assert_eq!(get("numpy").version, None, "unpinned: no version to check");
        assert_eq!(get("uvicorn").version.as_deref(), Some("0.20"), "a wildcard is a range, not a pin");
        assert!(!get("uvicorn").exact);
        assert_eq!(get("pkg").version.as_deref(), Some("1.0"));
        assert!(p.iter().all(|x| !["git", "other"].contains(&x.name.as_str())));
    }

    #[test]
    fn python_lockfiles() {
        let poetry = "[[package]]\nname = \"django\"\nversion = \"2.2.0\"\ncategory = \"main\"\n\n[[package]]\nname = \"pytest\"\nversion = \"7.0.0\"\ncategory = \"dev\"\n\n[[package]]\nname = \"vcs\"\nversion = \"0.1\"\n[package.source]\ntype = \"git\"\n";
        let p = parse_poetry_lock(poetry).unwrap();
        assert_eq!(names(&p), vec![n("django", "2.2.0"), n("pytest", "7.0.0")]);
        assert!(p.iter().find(|x| x.name == "pytest").unwrap().dev);
        let pip = r#"{"default":{"requests":{"version":"==2.25.1"},"vcs":{"git":"x"}},"develop":{"pytest":{"version":"==7.0.0"}}}"#;
        assert_eq!(names(&parse_pipfile_lock(pip).unwrap()), vec![n("pytest", "7.0.0"), n("requests", "2.25.1")]);
    }

    #[test]
    fn cargo_lock_keeps_only_registry_crates() {
        let c = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"g\"\nversion = \"1.0.0\"\nsource = \"git+https://x/g\"\n";
        assert_eq!(names(&parse_cargo_lock(c).unwrap()), vec![n("serde", "1.0.100")]);
    }

    #[test]
    fn go_sum_prefers_built_modules_and_strips_prefixes() {
        let s = "golang.org/x/text v0.3.0 h1:abc=\ngolang.org/x/text v0.3.0/go.mod h1:def=\ngithub.com/only/graph v1.0.0/go.mod h1:x=\ngithub.com/x/y v2.0.0+incompatible h1:z=\n";
        assert_eq!(names(&parse_go_sum(s).unwrap()), vec![n("github.com/x/y", "2.0.0"), n("golang.org/x/text", "0.3.0")]);
        assert_eq!(names(&parse_go_sum("a/b v1.0.0/go.mod h1:x=\n").unwrap()), vec![n("a/b", "1.0.0")], "go.mod-only falls back");
    }

    #[test]
    fn gemfile_lock_reads_only_top_level_specs_of_gem_sections() {
        let g = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.0)\n    nokogiri (1.13.0-x86_64-linux)\n      racc (~> 1.4)\n    rails (7.0.0)\n      rack (>= 2.0)\n\nGIT\n  remote: x\n  specs:\n    private (0.1.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails\n";
        assert_eq!(names(&parse_gemfile_lock(g).unwrap()), vec![n("nokogiri", "1.13.0"), n("rack", "2.0.0"), n("rails", "7.0.0")]);
    }

    #[test]
    fn composer_lock() {
        let c = r#"{"packages":[{"name":"monolog/monolog","version":"v1.25.0"},{"name":"x/dev","version":"dev-main"}],"packages-dev":[{"name":"phpunit/phpunit","version":"9.5.0"}]}"#;
        let p = parse_composer_lock(c).unwrap();
        assert_eq!(names(&p), vec![n("monolog/monolog", "1.25.0"), n("phpunit/phpunit", "9.5.0")]);
        assert!(p.iter().find(|x| x.name == "phpunit/phpunit").unwrap().dev);
    }

    #[test]
    fn manifests_become_inexact_floors() {
        let pj = r#"{"dependencies":{"lodash":"^4.17.15","a":"git+https://x","b":"workspace:*","c":"*","d":"npm:real@^2.0.0","e":"1.2.3","f":"file:../f"},"devDependencies":{"jest":"~27.0"}}"#;
        let p = parse_package_json(pj).unwrap();
        assert_eq!(names(&p), vec![n("jest", "27.0.0"), n("lodash", "4.17.15"), n("real", "2.0.0"), n("e", "1.2.3")].into_iter().collect::<std::collections::BTreeSet<_>>().into_iter().collect::<Vec<_>>());
        assert!(p.iter().all(|x| !x.exact), "a manifest never proves what is installed");

        let ct = "[dependencies]\nserde = \"1.0\"\ntokio = { version = \"1\", features = [\"full\"] }\nlocal = { path = \"../local\" }\ngit = { git = \"https://x\" }\nrenamed = { package = \"real-crate\", version = \"0.3\" }\n[dev-dependencies]\ntempfile = \"3\"\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n";
        assert_eq!(names(&parse_cargo_toml(ct).unwrap()), vec![n("libc", "0.2.0"), n("real-crate", "0.3.0"), n("serde", "1.0.0"), n("tempfile", "3.0.0"), n("tokio", "1.0.0")]);

        let pp = "[project]\ndependencies = [\"requests>=2.0\", \"click\"]\n[project.optional-dependencies]\ndev = [\"pytest==7.0.0\"]\n[tool.poetry.dependencies]\npython = \"^3.9\"\nflask = \"^2.0\"\n";
        let p = parse_pyproject(pp).unwrap();
        assert!(p.iter().any(|x| x.name == "flask" && x.version.as_deref() == Some("2.0")));
        assert!(p.iter().any(|x| x.name == "click" && x.version.is_none()));
        assert!(!p.iter().any(|x| x.name == "python"));

        let cj = r#"{"require":{"php":">=7.4","ext-json":"*","monolog/monolog":"^1.25","x/y":"dev-main"}}"#;
        assert_eq!(names(&parse_composer_json(cj).unwrap()), vec![n("monolog/monolog", "1.25")]);

        let gm = parse_go_mod("module x\n\nrequire (\n\tgolang.org/x/text v0.3.0 // indirect\n\tgithub.com/a/b v1.2.3\n)\nrequire github.com/c/d v2.0.0+incompatible\n").unwrap();
        assert_eq!(names(&gm), vec![n("github.com/a/b", "1.2.3"), n("github.com/c/d", "2.0.0"), n("golang.org/x/text", "0.3.0")]);

        let gf = "source 'https://rubygems.org'\ngem 'rails', '~> 7.0'\ngem \"rack\"\ngem 'priv', git: 'https://x'\ngem 'pg', '>= 1.0', '< 2'\n";
        let p = parse_gemfile(gf).unwrap();
        assert_eq!(p.iter().find(|x| x.name == "rails").unwrap().version.as_deref(), Some("7.0"));
        assert_eq!(p.iter().find(|x| x.name == "rack").unwrap().version, None);
        assert!(!p.iter().any(|x| x.name == "priv"));
        assert_eq!(p.iter().find(|x| x.name == "pg").unwrap().version.as_deref(), Some("1.0"));
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vp-deps-{name}-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn w(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    #[test]
    fn discovery_prefers_lockfiles_and_flags_manifest_only_directories() {
        let r = tmp("disc");
        w(&r, "web/package.json", r#"{"dependencies":{"lodash":"^4.0.0"}}"#);
        w(&r, "web/package-lock.json", r#"{"packages":{"node_modules/lodash":{"version":"4.17.15"}}}"#);
        w(&r, "api/package.json", r#"{"dependencies":{"express":"^4.0.0"}}"#); // no lockfile
        w(&r, "node_modules/evil/package.json", r#"{"dependencies":{"should-not-appear":"1.0.0"}}"#);
        w(&r, "svc/requirements.txt", "django==2.2.0\n");
        w(&r, "svc/pyproject.toml", "[project]\ndependencies=[\"ignored>=1\"]\n"); // requirements.txt already covers PyPI here
        let d = discover(&r).unwrap();
        let get = |n: &str| d.packages.iter().find(|p| p.name == n);
        assert_eq!(get("lodash").unwrap().version.as_deref(), Some("4.17.15"), "lockfile wins over the manifest range");
        assert!(get("lodash").unwrap().exact);
        assert_eq!(get("express").unwrap().version.as_deref(), Some("4.0.0"));
        assert!(!get("express").unwrap().exact);
        assert!(get("django").is_some());
        assert!(get("should-not-appear").is_none() && get("ignored").is_none());
        assert!(d.notes.iter().any(|n| n.contains("api/package.json") && n.contains("no lockfile")), "{:?}", d.notes);
        assert!(!d.notes.iter().any(|n| n.contains("web/package.json")));
    }

    #[test]
    fn a_root_lockfile_covers_workspace_members() {
        let r = tmp("ws");
        w(&r, "Cargo.lock", "[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n");
        w(&r, "Cargo.toml", "[workspace]\nmembers=[\"crates/a\"]\n");
        w(&r, "crates/a/Cargo.toml", "[dependencies]\nserde = \"1.0\"\n");
        let d = discover(&r).unwrap();
        assert_eq!(d.packages.len(), 1, "{:?}", d.packages);
        assert!(d.packages[0].exact);
    }

    #[test]
    fn same_package_in_two_files_is_one_row_with_both_sources() {
        let r = tmp("dup");
        w(&r, "a/package-lock.json", r#"{"packages":{"node_modules/lodash":{"version":"4.17.15"}}}"#);
        w(&r, "b/package-lock.json", r#"{"packages":{"node_modules/lodash":{"version":"4.17.15"}}}"#);
        let d = discover(&r).unwrap();
        assert_eq!(d.packages.len(), 1);
        assert!(d.packages[0].source.contains("a/package-lock.json") && d.packages[0].source.contains("b/package-lock.json"));
    }

    #[test]
    fn unparseable_files_are_noted_not_fatal_and_symlinks_are_not_followed() {
        let r = tmp("bad");
        w(&r, "package-lock.json", "{ not json");
        w(&r, "ok/requirements.txt", "flask==2.0.0\n");
        let outside = tmp("outside");
        w(&outside, "requirements.txt", "secret-outside==1.0.0\n");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, r.join("link")).unwrap();
        let d = discover(&r).unwrap();
        assert!(d.notes.iter().any(|n| n.contains("could not parse package-lock.json")));
        assert!(d.packages.iter().any(|p| p.name == "flask"));
        assert!(!d.packages.iter().any(|p| p.name == "secret-outside"), "must not follow a symlink out of the tree");
    }

    #[test]
    fn missing_or_non_directory_paths_are_errors() {
        assert!(discover(Path::new("/definitely/not/here")).is_err());
        let r = tmp("file");
        w(&r, "f.txt", "x");
        assert!(discover(&r.join("f.txt")).is_err());
    }
}
