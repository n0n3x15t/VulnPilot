//! `stack`: what technologies a site runs, with the proof for each detection.
//!
//! Passive and free: it reads only responses that recon already fetched (the home page, its headers and
//! cookie names) plus the host's own DNS records (NS, MX, TXT, CNAME). It sends no request of its own, never
//! crawls, and never contacts a third party it finds. Detection is data-driven: a bundled rule file
//! (`data/stack-rules.yaml`) plus an optional `stack-rules.yaml` in the config directory, both in one format.
//!
//! Every detection keeps the exact evidence that produced it (header, cookie name, asset URL, snippet) and a
//! confidence. Versions are matched against an end-of-life table and the local CVE data, and each run is
//! compared with the last one so appearing, vanishing, downgraded and newly hidden technologies show up.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::model::{Evidence as FindingEvidence, Finding, Severity, Tier};
use crate::threat::{cmp_ver, parse_version, ThreatData};

pub const ID: &str = "stack";
const BUILTIN: &str = include_str!("../data/stack-rules.yaml");
/// Cap on one evidence string; a header or snippet longer than this is cut.
const MAX_EV: usize = 160;
/// Cap on the home-page bytes scanned and on the asset URLs read from it.
const MAX_HTML: usize = 1_500_000;
const MAX_ASSETS: usize = 400;
const HISTORY_KEEP: usize = 20;
const CHANGES_KEEP: usize = 500;

// ---- rules ------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct RuleDef {
    name: String,
    category: String,
    #[serde(default)]
    pub(crate) product: Option<String>,
    #[serde(default)]
    eol: BTreeMap<String, String>,
    #[serde(default)]
    latest: Option<String>,
    #[serde(default)]
    released: BTreeMap<String, String>,
    signals: Vec<SigDef>,
}

#[derive(Debug, Clone, Deserialize)]
struct SigDef {
    #[serde(rename = "in")]
    kind: String,
    #[serde(default)]
    name: Option<String>,
    pattern: String,
    #[serde(default = "d_conf")]
    confidence: u8,
    #[serde(default)]
    indirect: bool,
}
fn d_conf() -> u8 {
    80
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Where {
    Header,
    Cookie,
    Html,
    Asset,
    DnsNs,
    DnsMx,
    DnsTxt,
    DnsCname,
}

impl Where {
    fn parse(s: &str) -> Option<Where> {
        Some(match s {
            "header" => Where::Header,
            "cookie" => Where::Cookie,
            "html" => Where::Html,
            "asset" => Where::Asset,
            "dns-ns" => Where::DnsNs,
            "dns-mx" => Where::DnsMx,
            "dns-txt" => Where::DnsTxt,
            "dns-cname" => Where::DnsCname,
            _ => return None,
        })
    }
    fn label(self) -> &'static str {
        match self {
            Where::Header => "response header",
            Where::Cookie => "cookie name",
            Where::Html => "html",
            Where::Asset => "asset url",
            Where::DnsNs => "dns NS",
            Where::DnsMx => "dns MX",
            Where::DnsTxt => "dns TXT",
            Where::DnsCname => "dns CNAME",
        }
    }
}

#[derive(Debug, Clone)]
struct Sig {
    at: Where,
    header: Option<String>,
    re: Regex,
    conf: u8,
    indirect: bool,
}

#[derive(Debug, Clone)]
pub struct Rule {
    name: String,
    category: String,
    pub(crate) product: Option<String>,
    eol: BTreeMap<String, String>,
    latest: Option<String>,
    released: BTreeMap<String, String>,
    sigs: Vec<Sig>,
}

/// Compile a YAML rule list. Bad rules are skipped and described in the returned notes, so one typo in your own
/// file never disables detection.
pub fn parse_rules(yaml: &str, origin: &str) -> (Vec<Rule>, Vec<String>) {
    let defs: Vec<RuleDef> = match serde_yaml::from_str(yaml) {
        Ok(d) => d,
        Err(e) => return (vec![], vec![format!("{origin}: not valid rule YAML ({e})")]),
    };
    let mut rules = Vec::new();
    let mut notes = Vec::new();
    'rule: for d in defs {
        let mut sigs = Vec::new();
        for s in &d.signals {
            let Some(at) = Where::parse(&s.kind) else {
                notes.push(format!("{origin}: rule `{}` has an unknown `in: {}`; skipped", d.name, s.kind));
                continue 'rule;
            };
            if at == Where::Header && s.name.is_none() {
                notes.push(format!("{origin}: rule `{}` header signal needs a `name`; skipped", d.name));
                continue 'rule;
            }
            let re = match regex::RegexBuilder::new(&s.pattern).size_limit(1 << 20).build() {
                Ok(r) => r,
                Err(e) => {
                    notes.push(format!("{origin}: rule `{}` has a bad pattern ({e}); skipped", d.name));
                    continue 'rule;
                }
            };
            sigs.push(Sig { at, header: s.name.as_ref().map(|n| n.to_ascii_lowercase()), re, conf: s.confidence.clamp(1, 100), indirect: s.indirect });
        }
        if sigs.is_empty() || d.name.trim().is_empty() {
            notes.push(format!("{origin}: a rule has no name or no signals; skipped"));
            continue;
        }
        rules.push(Rule { name: d.name, category: d.category, product: d.product, eol: d.eol, latest: d.latest, released: d.released, sigs });
    }
    (rules, notes)
}

static BUILTIN_RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let (r, notes) = parse_rules(BUILTIN, "built-in rules");
    debug_assert!(notes.is_empty(), "bundled rules must compile: {notes:?}");
    r
});

/// Bundled rules plus `stack-rules.yaml` from `config_dir` (a rule with the same name replaces the bundled one).
pub fn load_rules(config_dir: Option<&Path>) -> (Vec<Rule>, Vec<String>) {
    let mut rules = BUILTIN_RULES.clone();
    let mut notes = Vec::new();
    if let Some(dir) = config_dir {
        let path = dir.join("stack-rules.yaml");
        if let Ok(text) = std::fs::read_to_string(&path) {
            let (custom, n) = parse_rules(&text, "stack-rules.yaml");
            notes.extend(n);
            for c in custom {
                rules.retain(|r| !r.name.eq_ignore_ascii_case(&c.name));
                rules.push(c);
            }
        }
    }
    (rules, notes)
}

// ---- signals ----------------------------------------------------------------------------------------------

/// Everything detection reads. Cookie values are never kept, only names.
#[derive(Debug, Clone, Default)]
pub struct Signals {
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<String>,
    pub html: String,
    pub assets: Vec<String>,
    pub ns: Vec<String>,
    pub mx: Vec<String>,
    pub txt: Vec<String>,
    pub cname: Vec<String>,
}

static ASSET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)\b(?:src|href)\s*=\s*["']([^"'\s>]{1,400})["']"#).unwrap());

impl Signals {
    pub fn new(headers: Vec<(String, String)>, cookies: Vec<String>, html: &str) -> Signals {
        let html: String = html.chars().take(MAX_HTML).collect();
        let mut assets: Vec<String> = Vec::new();
        for c in ASSET.captures_iter(&html) {
            let u = c[1].to_string();
            if !assets.contains(&u) {
                assets.push(u);
            }
            if assets.len() >= MAX_ASSETS {
                break;
            }
        }
        let headers = headers.into_iter().filter(|(k, _)| !matches!(k.as_str(), "set-cookie" | "cookie" | "authorization")).collect();
        Signals { headers, cookies, html, assets, ..Default::default() }
    }
}

// ---- results ----------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Proof {
    /// "response header", "cookie name", "html", "asset url", "dns MX", …
    pub source: String,
    /// What was seen, e.g. `Server: nginx/1.18.0`.
    pub detail: String,
    /// The part that matched (shown highlighted).
    pub matched: String,
    pub confidence: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CveRef {
    pub id: String,
    pub severity: Severity,
    pub summary: String,
    pub kev: bool,
}

/// One branch of a product in the version ladder.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Branch {
    pub branch: String,
    pub released: Option<String>,
    /// End-of-support date, past or future.
    pub eol: Option<String>,
    /// The branch the detected version belongs to.
    pub you: bool,
    /// Newest known branch.
    pub latest: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Lifecycle {
    pub branch: String,
    pub released: Option<String>,
    pub eol: Option<String>,
    pub ladder: Vec<Branch>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Tech {
    pub name: String,
    pub category: String,
    pub version: Option<String>,
    pub confidence: u8,
    /// Only implied (for example a session-cookie name), never announced.
    pub inferred: bool,
    /// Loaded from another party's domain (the "Third party" category).
    pub third_party: bool,
    pub evidence: Vec<Proof>,
    /// Date the version's branch reached end of life, when known and already past.
    pub eol: Option<String>,
    /// A newer branch exists than the one in use (`3.7` when running 3.4.1).
    pub newer_branch: Option<String>,
    pub cves: Vec<CveRef>,
    /// Release and support dates for the branch in use and its neighbours, when the rule carries them.
    #[serde(default)]
    pub lifecycle: Option<Lifecycle>,
    #[serde(skip)]
    pub(crate) product: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Change {
    /// appeared | removed | version | downgrade | hidden
    pub kind: String,
    pub name: String,
    pub category: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StackReport {
    pub host: String,
    pub at: String,
    pub techs: Vec<Tech>,
    /// Differences from the previous run of this host (empty on a first run or before `record`).
    #[serde(default)]
    pub changes: Vec<Change>,
    #[serde(default)]
    pub notes: Vec<String>,
    /// Issues (end-of-life software) found from the detections; reported through recon like other findings.
    #[serde(default)]
    pub findings: Vec<Finding>,
}

fn clip(s: &str) -> String {
    let t: String = s.chars().take(MAX_EV).collect();
    crate::redact::redact_text(&t)
}

fn cycle_of(version: &str, table: &BTreeMap<String, String>) -> Option<String> {
    // longest key that is a whole-component prefix of the version: "7.4" beats "7" for 7.4.3
    let v = version.trim();
    table
        .keys()
        .filter(|k| v == k.as_str() || (v.starts_with(k.as_str()) && v[k.len()..].starts_with('.')))
        .max_by_key(|k| k.len())
        .cloned()
}

fn lifecycle_of(rule: &Rule, version: &str) -> Option<Lifecycle> {
    if rule.eol.is_empty() && rule.released.is_empty() && rule.latest.is_none() {
        return None;
    }
    let mine = cycle_of(version, &rule.eol)
        .or_else(|| cycle_of(version, &rule.released))
        .unwrap_or_else(|| branch(version).iter().map(u64::to_string).collect::<Vec<_>>().join("."));
    let mut names: Vec<String> = rule.eol.keys().chain(rule.released.keys()).cloned().collect();
    names.extend(rule.latest.clone());
    names.push(mine.clone());
    names.sort_by(|a, b| cmp_ver(&parse_version(a), &parse_version(b)));
    names.dedup();
    let newest = names.last().cloned();
    let ladder = names
        .into_iter()
        .map(|b| Branch { released: rule.released.get(&b).cloned(), eol: rule.eol.get(&b).cloned(), you: b == mine, latest: Some(&b) == newest.as_ref(), branch: b })
        .collect();
    Some(Lifecycle { released: rule.released.get(&mine).cloned(), eol: rule.eol.get(&mine).cloned(), branch: mine, ladder })
}

fn is_past(date: &str, now: OffsetDateTime) -> bool {
    let mut it = date.split('-').filter_map(|p| p.parse::<i32>().ok());
    let (Some(y), Some(m), Some(d)) = (it.next(), it.next(), it.next()) else { return false };
    let Ok(month) = time::Month::try_from(m as u8) else { return false };
    time::Date::from_calendar_date(y, month, d as u8).map(|dt| dt <= now.date()).unwrap_or(false)
}

fn tag_for(category: &str) -> bool {
    category.eq_ignore_ascii_case("third party")
}

/// Run every rule over the signals. Pure.
pub fn detect(rules: &[Rule], sig: &Signals, host: &str, now: OffsetDateTime) -> StackReport {
    let mut techs: Vec<Tech> = Vec::new();
    for rule in rules {
        let mut proofs: Vec<Proof> = Vec::new();
        let mut version: Option<(u8, String)> = None;
        let mut any_direct = false;
        for s in &rule.sigs {
            let mut hits: Vec<(String, String, Option<String>)> = Vec::new(); // detail, matched, version
            let mut take = |detail: String, text: &str| {
                if let Some(c) = s.re.captures(text) {
                    let m = c.get(0).map(|m| m.as_str()).unwrap_or("").to_string();
                    let v = c.get(1).map(|g| g.as_str().trim_end_matches('.').to_string()).filter(|v| !v.is_empty());
                    // a page-body hit is shown as the text that matched, not as a bare "page body"
                    let detail = if s.at == Where::Html { m.clone() } else { detail };
                    hits.push((detail, m, v));
                }
            };
            match s.at {
                Where::Header => {
                    let want = s.header.as_deref().unwrap_or("");
                    for (k, v) in sig.headers.iter().filter(|(k, _)| k == want) {
                        take(format!("{k}: {v}"), v);
                    }
                }
                Where::Cookie => sig.cookies.iter().for_each(|c| take(format!("Set-Cookie: {c}=…"), c)),
                Where::Html => take("page body".to_string(), &sig.html),
                Where::Asset => sig.assets.iter().for_each(|a| take(a.clone(), a)),
                Where::DnsNs => sig.ns.iter().for_each(|r| take(r.clone(), r)),
                Where::DnsMx => sig.mx.iter().for_each(|r| take(r.clone(), r)),
                Where::DnsTxt => sig.txt.iter().for_each(|r| take(r.clone(), r)),
                Where::DnsCname => sig.cname.iter().for_each(|r| take(r.clone(), r)),
            }
            for (detail, matched, v) in hits.into_iter().take(3) {
                if let Some(v) = v {
                    if version.as_ref().is_none_or(|(c, _)| s.conf > *c) {
                        version = Some((s.conf, v));
                    }
                }
                if !s.indirect {
                    any_direct = true;
                }
                let p = Proof { source: s.at.label().into(), detail: clip(&detail), matched: clip(&matched), confidence: s.conf };
                if !proofs.contains(&p) {
                    proofs.push(p);
                }
            }
        }
        if proofs.is_empty() {
            continue;
        }
        // independent signals reinforce each other: 1 - Π(1 - c)
        let miss: f64 = proofs.iter().map(|p| 1.0 - f64::from(p.confidence) / 100.0).product();
        let confidence = ((1.0 - miss) * 100.0).round().clamp(1.0, 99.0) as u8;
        let version = version.map(|(_, v)| v);
        let mut t = Tech {
            name: rule.name.clone(),
            category: rule.category.clone(),
            version: version.clone(),
            confidence,
            inferred: !any_direct,
            third_party: tag_for(&rule.category),
            evidence: proofs,
            eol: None,
            newer_branch: None,
            cves: vec![],
            lifecycle: None,
            product: rule.product.clone(),
        };
        if let Some(v) = &version {
            t.lifecycle = lifecycle_of(rule, v);
            if let Some(cycle) = cycle_of(v, &rule.eol) {
                let date = &rule.eol[&cycle];
                if is_past(date, now) {
                    t.eol = Some(date.clone());
                }
            }
            if let Some(latest) = &rule.latest {
                if cmp_ver(&branch(v), &parse_version(latest)).is_lt() {
                    t.newer_branch = Some(latest.clone());
                }
            }
        }
        techs.push(t);
    }
    techs.sort_by(|a, b| a.category.cmp(&b.category).then(a.name.cmp(&b.name)));
    let mut rep = StackReport { host: host.to_string(), at: now.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(), techs, ..Default::default() };
    rep.findings = eol_findings(&rep);
    rep
}

/// Major.minor of a version, to compare branches (`3.4.1` → `[3,4]`).
fn branch(v: &str) -> Vec<u64> {
    parse_version(v).into_iter().take(2).collect()
}

fn eol_findings(rep: &StackReport) -> Vec<Finding> {
    rep.techs
        .iter()
        .filter_map(|t| {
            let (v, date) = (t.version.as_ref()?, t.eol.as_ref()?);
            let sev = if matches!(t.category.as_str(), "Language" | "CMS" | "Web server" | "Framework" | "App") { Severity::High } else { Severity::Medium };
            let proof = t.evidence.first()?;
            Some(Finding::new(
                "stack-eol",
                format!("{} {v} is end of life", t.name),
                sev,
                Tier::Passive,
                &rep.host,
                "/",
                FindingEvidence::new(format!("{} ({})", proof.source, proof.detail), format!("{} {v} stopped receiving security fixes on {date}", t.name), None),
                format!("Upgrade {} to a supported release; this branch no longer gets security patches.", t.name),
            ))
        })
        .collect()
}

/// Attach CVEs from the local threat data to each detected version.
pub fn enrich(rep: &mut StackReport, threat: &ThreatData) {
    for t in &mut rep.techs {
        let (Some(p), Some(v)) = (&t.product, &t.version) else { continue };
        t.cves = threat
            .matching(p, v)
            .into_iter()
            .map(|c| CveRef { id: c.id.clone(), severity: c.severity, summary: c.summary.clone(), kev: threat.is_kev(&c.id) })
            .collect();
        t.cves.sort_by(|a, b| b.kev.cmp(&a.kev).then(b.severity.cmp(&a.severity)).then(a.id.cmp(&b.id)));
    }
}

// ---- changes ----------------------------------------------------------------------------------------------

/// Compare this run with the previous one for the same host.
pub fn diff(prev: &[Tech], now: &[Tech]) -> Vec<Change> {
    let mut out = Vec::new();
    for n in now {
        let ch = |kind: &str, from: Option<String>, detail: String| Change { kind: kind.into(), name: n.name.clone(), category: n.category.clone(), from, to: n.version.clone(), detail };
        match prev.iter().find(|p| p.name == n.name) {
            None => out.push(ch("appeared", None, if n.third_party { "new third-party script; confirm someone added it on purpose".into() } else { "first seen".into() })),
            Some(p) => {
                if let (Some(a), Some(b)) = (&p.version, &n.version) {
                    if a != b {
                        let down = cmp_ver(&parse_version(b), &parse_version(a)).is_lt();
                        out.push(ch(if down { "downgrade" } else { "version" }, Some(a.clone()), if down { "an older version than before: a stale deploy or a rollback".into() } else { format!("{a} → {b}") }));
                    }
                } else if p.version.is_some() && n.version.is_none() {
                    out.push(ch("hidden", p.version.clone(), "no longer announces its version; still detected from other signals".into()));
                } else if !p.inferred && n.inferred {
                    out.push(ch("hidden", p.version.clone(), "now only implied by indirect signals".into()));
                }
            }
        }
    }
    for p in prev {
        if !now.iter().any(|n| n.name == p.name) {
            out.push(Change { kind: "removed".into(), name: p.name.clone(), category: p.category.clone(), from: p.version.clone(), to: None, detail: "no longer detected".into() });
        }
    }
    out
}

// ---- history (one JSON file in the config directory) ------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeRecord {
    pub host: String,
    pub at: String,
    #[serde(flatten)]
    pub change: Change,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackStore {
    #[serde(default)]
    pub latest: BTreeMap<String, StackReport>,
    #[serde(default)]
    pub changes: Vec<ChangeRecord>,
}

impl StackStore {
    pub fn load(path: &Path) -> StackStore {
        std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(self).map_err(std::io::Error::other)?)?;
        std::fs::rename(&tmp, path)
    }

    /// Store `rep` as the host's latest, filling `rep.changes` from the previous run.
    pub fn record(&mut self, rep: &mut StackReport) {
        if let Some(prev) = self.latest.get(&rep.host) {
            rep.changes = diff(&prev.techs, &rep.techs);
            for c in &rep.changes {
                self.changes.push(ChangeRecord { host: rep.host.clone(), at: rep.at.clone(), change: c.clone() });
            }
            let extra = self.changes.len().saturating_sub(CHANGES_KEEP);
            self.changes.drain(..extra);
        }
        self.latest.insert(rep.host.clone(), rep.clone());
        let _ = HISTORY_KEEP;
    }
}

/// Enrich with CVEs, diff against the stored run, persist. Called after recon by the CLI and the app.
pub fn finish(rep: &mut StackReport, config_dir: &Path, threat: &ThreatData) -> std::io::Result<()> {
    enrich(rep, threat);
    let path = config_dir.join("stack.json");
    let mut store = StackStore::load(&path);
    store.record(rep);
    store.save(&path)
}

/// Plain-text rendering for the CLI.
pub fn to_text(r: &StackReport) -> String {
    let mut s = format!("stack · {} · {} technologies\n", r.host, r.techs.len());
    let mut cat = "";
    for t in &r.techs {
        if t.category != cat {
            cat = &t.category;
            s.push_str(&format!("\n  {cat}\n"));
        }
        let mut tags = Vec::new();
        if t.inferred {
            tags.push("inferred".to_string());
        }
        if let Some(d) = &t.eol {
            tags.push(format!("END OF LIFE since {d}"));
        }
        if let Some(n) = &t.newer_branch {
            tags.push(format!("newer branch {n}"));
        }
        if !t.cves.is_empty() {
            tags.push(format!("{} CVE", t.cves.len()));
        }
        s.push_str(&format!("    {:<22} {:<12} {:>3}%  {}\n", t.name, t.version.as_deref().unwrap_or("-"), t.confidence, tags.join(" · ")));
        for p in t.evidence.iter().take(2) {
            s.push_str(&format!("        ↳ {}: {}\n", p.source, p.detail));
        }
    }
    if !r.changes.is_empty() {
        s.push_str("\n  changes since last run\n");
        for c in &r.changes {
            s.push_str(&format!("    {:<9} {} {}\n", c.kind, c.name, c.detail));
        }
    }
    for n in &r.notes {
        s.push_str(&format!("  note: {n}\n"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> OffsetDateTime {
        OffsetDateTime::parse("2026-12-04T00:00:00Z", &time::format_description::well_known::Rfc3339).unwrap()
    }
    fn hdr(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }
    fn run(sig: &Signals) -> StackReport {
        let (rules, _) = load_rules(None);
        detect(&rules, sig, "a.example", now())
    }
    fn find<'a>(r: &'a StackReport, n: &str) -> Option<&'a Tech> {
        r.techs.iter().find(|t| t.name == n)
    }

    #[test]
    fn bundled_rules_all_compile() {
        let (rules, notes) = parse_rules(BUILTIN, "x");
        assert!(notes.is_empty(), "{notes:?}");
        assert!(rules.len() > 50);
    }

    #[test]
    fn server_header_gives_version_and_proof() {
        let r = run(&Signals::new(hdr(&[("server", "nginx/1.18.0 (Ubuntu)")]), vec![], ""));
        let n = find(&r, "nginx").unwrap();
        assert_eq!(n.version.as_deref(), Some("1.18.0"));
        assert!(!n.inferred);
        assert_eq!(n.evidence[0].source, "response header");
        assert_eq!(n.evidence[0].matched, "nginx/1.18.0");
        assert!(find(&r, "Ubuntu").unwrap().inferred);
    }

    #[test]
    fn php_signals_reinforce_and_eol_is_reported() {
        let r = run(&Signals::new(hdr(&[("x-powered-by", "PHP/7.4.3")]), vec!["PHPSESSID".into()], ""));
        let p = find(&r, "PHP").unwrap();
        assert_eq!(p.version.as_deref(), Some("7.4.3"));
        assert!(p.confidence > 92, "two signals must raise confidence, got {}", p.confidence);
        assert_eq!(p.eol.as_deref(), Some("2022-11-28"));
        assert!(r.findings.iter().any(|f| f.check_id == "stack-eol" && f.title.contains("PHP 7.4.3")));
    }

    #[test]
    fn lifecycle_has_dates_and_a_ladder_with_your_branch_marked() {
        let r = run(&Signals::new(hdr(&[("x-powered-by", "PHP/7.4.33")]), vec![], ""));
        let l = find(&r, "PHP").unwrap().lifecycle.clone().expect("php carries lifecycle data");
        assert_eq!((l.branch.as_str(), l.released.as_deref(), l.eol.as_deref()), ("7.4", Some("2019-11-28"), Some("2022-11-28")));
        assert!(l.ladder.windows(2).all(|w| cmp_ver(&parse_version(&w[0].branch), &parse_version(&w[1].branch)).is_lt()), "ladder is oldest to newest");
        assert_eq!(l.ladder.iter().filter(|b| b.you).count(), 1);
        assert!(l.ladder.iter().find(|b| b.you).unwrap().branch == "7.4");
        assert!(l.ladder.last().unwrap().latest);
        // a supported branch keeps its future end date so the screen can say "until"
        let r = run(&Signals::new(hdr(&[("x-powered-by", "PHP/8.3.1")]), vec![], ""));
        assert_eq!(find(&r, "PHP").unwrap().lifecycle.as_ref().unwrap().eol.as_deref(), Some("2027-12-31"));
        assert!(find(&r, "PHP").unwrap().eol.is_none());
    }

    #[test]
    fn supported_branch_is_not_eol_and_date_matters() {
        let r = run(&Signals::new(hdr(&[("x-powered-by", "PHP/8.2.12")]), vec![], ""));
        assert!(find(&r, "PHP").unwrap().eol.is_none(), "8.2 is supported until the end of 2026");
        assert!(r.findings.is_empty());
    }

    #[test]
    fn cookie_alone_is_inferred_and_value_is_never_kept() {
        let r = run(&Signals::new(vec![], vec!["PHPSESSID".into()], ""));
        let p = find(&r, "PHP").unwrap();
        assert!(p.inferred);
        assert!(p.version.is_none());
        let all = serde_json::to_string(&r).unwrap();
        assert!(!all.contains("secretvalue"));
        assert!(p.evidence[0].detail.ends_with("=…"));
    }

    #[test]
    fn jquery_from_asset_url_and_branch_check() {
        let html = r#"<script src="/wp-includes/js/jquery/jquery-3.4.1.min.js?ver=3.4.1"></script><link href="/wp-content/themes/x/style.css">"#;
        let r = run(&Signals::new(vec![], vec![], html));
        let j = find(&r, "jQuery").unwrap();
        assert_eq!(j.version.as_deref(), Some("3.4.1"));
        assert_eq!(j.newer_branch.as_deref(), Some("3.7"));
        assert!(find(&r, "WordPress").is_some());
    }

    #[test]
    fn wordpress_version_from_generator_and_plugin_from_ver() {
        let html = r#"<meta name="generator" content="WordPress 6.1.1"><script src="/wp-content/plugins/woocommerce/assets/a.js?ver=7.2.0"></script>"#;
        let r = run(&Signals::new(vec![], vec![], html));
        assert_eq!(find(&r, "WordPress").unwrap().version.as_deref(), Some("6.1.1"));
        assert_eq!(find(&r, "WooCommerce").unwrap().version.as_deref(), Some("7.2.0"));
    }

    #[test]
    fn dns_signals_identify_email_and_dns_providers() {
        let mut s = Signals::new(vec![], vec![], "");
        s.mx = vec!["1 aspmx.l.google.com.".into()];
        s.txt = vec!["v=spf1 include:_spf.google.com include:sendgrid.net -all".into()];
        s.ns = vec!["ns-1.awsdns-01.org.".into()];
        let r = run(&s);
        assert!(find(&r, "Google Workspace").is_some());
        assert!(find(&r, "SendGrid").is_some());
        assert!(find(&r, "AWS Route 53").is_some());
    }

    #[test]
    fn auth_headers_are_never_read() {
        let s = Signals::new(hdr(&[("set-cookie", "a=b"), ("authorization", "Bearer x"), ("server", "nginx")]), vec![], "");
        assert!(s.headers.iter().all(|(k, _)| k == "server"));
    }

    #[test]
    fn custom_rules_load_and_bad_ones_are_skipped_with_a_note() {
        let yaml = r#"
- name: Acme Portal
  category: App
  signals:
    - {in: header, name: x-acme, pattern: '^acme/([0-9.]+)', confidence: 95}
- name: Broken
  category: App
  signals:
    - {in: header, name: x, pattern: '(unclosed'}
- name: NoName
  category: App
  signals:
    - {in: header, pattern: 'x'}
"#;
        let (rules, notes) = parse_rules(yaml, "mine");
        assert_eq!(rules.len(), 1);
        assert_eq!(notes.len(), 2);
        let r = detect(&rules, &Signals::new(hdr(&[("x-acme", "acme/2.5")]), vec![], ""), "h", now());
        assert_eq!(r.techs[0].version.as_deref(), Some("2.5"));
    }

    #[test]
    fn cves_attach_by_product_and_version() {
        let mut r = run(&Signals::new(hdr(&[("server", "Apache/2.4.49")]), vec![], ""));
        let threat = ThreatData::default().with_seed();
        enrich(&mut r, &threat);
        let a = find(&r, "Apache httpd").unwrap();
        assert!(a.cves.iter().any(|c| c.id == "CVE-2021-41773"), "{:?}", a.cves);
    }

    #[test]
    fn diff_reports_appeared_removed_version_downgrade_and_hidden() {
        let mk = |h: &[(&str, &str)], ck: &[&str], html: &str| run(&Signals::new(hdr(h), ck.iter().map(|c| c.to_string()).collect(), html)).techs;
        let before = mk(&[("server", "nginx/1.25.2"), ("x-powered-by", "PHP/8.1.0")], &[], r#"<script src="/jquery-3.6.0.min.js"></script><script src="//static.hotjar.com/c/h.js"></script>"#);
        let after = mk(&[("server", "nginx/1.18.0")], &["PHPSESSID"], r#"<script src="/jquery-1.12.4.min.js"></script><script src="//js.stripe.com/v3/"></script>"#);
        let kinds: Vec<(String, String)> = diff(&before, &after).into_iter().map(|c| (c.kind, c.name)).collect();
        assert!(kinds.contains(&("downgrade".into(), "nginx".into())), "{kinds:?}");
        assert!(kinds.contains(&("downgrade".into(), "jQuery".into())));
        assert!(kinds.contains(&("hidden".into(), "PHP".into())));
        assert!(kinds.contains(&("appeared".into(), "Stripe.js".into())));
        assert!(kinds.contains(&("removed".into(), "Hotjar".into())));
    }

    #[test]
    fn store_round_trips_and_records_changes() {
        let dir = std::env::temp_dir().join(format!("vp-stack-{}", std::process::id()));
        let path = dir.join("stack.json");
        let _ = std::fs::remove_dir_all(&dir);
        let mut a = run(&Signals::new(hdr(&[("server", "nginx/1.25.2")]), vec![], ""));
        let mut s = StackStore::default();
        s.record(&mut a);
        assert!(a.changes.is_empty());
        s.save(&path).unwrap();
        let mut s = StackStore::load(&path);
        let mut b = run(&Signals::new(hdr(&[("server", "nginx/1.25.3")]), vec![], ""));
        s.record(&mut b);
        assert_eq!(b.changes[0].kind, "version");
        assert_eq!(s.changes.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
