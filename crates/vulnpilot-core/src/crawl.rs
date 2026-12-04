//! `crawl`: mirror an in-scope website and work out which packages it ships.
//!
//! The crawl never leaves the scope file: every request goes through the `ScopedClient` (scope, rate limit, audit
//! log, stop flag), links to other hosts are listed and never fetched, and only plain GETs are sent. Anything that
//! looks state-changing (`/logout`, `/delete/…`) is skipped. Text assets (html, js, css, json, source maps) are
//! saved to a local mirror folder; images, fonts and media are not downloaded.
//!
//! "Packages" come from what the site publishes: library banners and file names in its scripts, CDN URLs (read from
//! the page, never fetched), `package.json` files inside published source maps, and exposed manifests/lockfiles
//! (`/package.json`, `/composer.lock`, …). The result feeds the same OSV audit as `audit`, so the vulnerable ones
//! become findings with fixed versions.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use url::Url;

use crate::client::ScopedClient;
use crate::deps::{Discovered, Package, NPM};
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::scope::HostEntry;

pub const ID: &str = "crawl";
const MAX_JS_ANALYSED: usize = 2_000_000;
const MAX_PER_PATH_VARIANTS: usize = 3;

#[derive(Debug, Clone)]
pub struct CrawlOptions {
    pub max_pages: usize,
    pub max_depth: usize,
    /// Stop after this many bytes have been downloaded in total.
    pub max_total_bytes: usize,
    /// Fetch `//# sourceMappingURL` files of same-host scripts (they list the packages bundled in).
    pub fetch_maps: bool,
    /// Probe a fixed short list of dependency manifests (`/package.json`, `/composer.lock`, …).
    pub probe_manifests: bool,
    /// Where to save the mirror. `None`: analyse only, save nothing.
    pub mirror_dir: Option<PathBuf>,
}

impl Default for CrawlOptions {
    fn default() -> Self {
        CrawlOptions { max_pages: 60, max_depth: 3, max_total_bytes: 40_000_000, fetch_maps: true, probe_manifests: true, mirror_dir: None }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Fetched {
    pub url: String,
    pub status: u16,
    pub bytes: usize,
    pub kind: String,
    /// Path inside the mirror folder, when saved.
    pub saved: Option<String>,
}

/// One package the site ships, and how we know.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Component {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    /// "source map package.json", "library banner", "CDN url", "file name", "exposed manifest".
    pub how: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CrawlReport {
    pub host: String,
    pub pages: Vec<Fetched>,
    pub packages: Vec<Component>,
    /// Bundled packages named without a version (listed, cannot be audited).
    pub unversioned: Vec<String>,
    /// Links to other hosts: listed, never fetched.
    pub external_hosts: Vec<String>,
    pub mirror_dir: Option<String>,
    pub total_bytes: usize,
    pub notes: Vec<String>,
    pub findings: Vec<Finding>,
    pub stopped: bool,
}

impl CrawlReport {
    /// The packages in the shape the dependency audit takes.
    pub fn discovered(&self, manifests: Discovered) -> Discovered {
        let mut d = manifests;
        let mut seen: HashSet<(String, String, String)> = d.packages.iter().filter_map(|p| Some((p.ecosystem.clone(), p.name.clone(), p.version.clone()?))).collect();
        for c in &self.packages {
            if seen.insert((c.ecosystem.clone(), c.name.clone(), c.version.clone())) {
                d.packages.push(Package { ecosystem: c.ecosystem.clone(), name: c.name.clone(), version: Some(c.version.clone()), exact: true, dev: false, source: format!("{} ({})", c.source, c.how) });
            }
        }
        d.notes.extend(self.notes.iter().cloned());
        d
    }
}

// ---- pure analysis ------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Html,
    Js,
    Css,
    Map,
    Json,
    Text,
    Skip,
}

fn kind_of(url: &Url, content_type: Option<&str>) -> Kind {
    let path = url.path().to_ascii_lowercase();
    let ext = path.rsplit('.').next().filter(|e| e.len() <= 5 && !e.contains('/')).unwrap_or("");
    match ext {
        "js" | "mjs" => return Kind::Js,
        "css" => return Kind::Css,
        "map" => return Kind::Map,
        "json" | "webmanifest" => return Kind::Json,
        "xml" | "txt" => return Kind::Text,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "ico" | "svg" | "woff" | "woff2" | "ttf" | "otf" | "eot" | "mp4" | "webm" | "mp3" | "ogg" | "pdf" | "zip" | "gz" | "tgz" | "wasm" | "bin" | "exe" | "dmg" | "iso" => return Kind::Skip,
        "html" | "htm" | "php" | "asp" | "aspx" | "jsp" => return Kind::Html,
        _ => {}
    }
    match content_type.map(|c| c.to_ascii_lowercase()) {
        Some(c) if c.contains("html") => Kind::Html,
        Some(c) if c.contains("javascript") => Kind::Js,
        Some(c) if c.contains("css") => Kind::Css,
        Some(c) if c.contains("json") => Kind::Json,
        Some(c) if c.starts_with("text/") || c.contains("xml") => Kind::Text,
        Some(c) if c.starts_with("image/") || c.starts_with("font/") || c.starts_with("video/") || c.starts_with("audio/") || c.contains("octet-stream") => Kind::Skip,
        _ => Kind::Html, // unknown extension and no type: most likely a page route
    }
}

static HREF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)<a\b[^>]*?\shref\s*=\s*["']([^"'\s>]{1,500})["']"#).unwrap());
static ASSET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)<(?:script|link)\b[^>]*?\s(?:src|href)\s*=\s*["']([^"'\s>]{1,500})["']"#).unwrap());
static SOURCE_MAP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)//[#@]\s*sourceMappingURL=([^\s*]+)").unwrap());
static RISKY_PATH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(log[-_]?out|sign[-_]?out|delete|remove|unsubscribe|destroy|revoke|reset|cancel|disable|purge|wipe)").unwrap());

/// Resolve `href` against `base`, drop the fragment, keep only http(s).
pub fn resolve(base: &Url, href: &str) -> Option<Url> {
    let h = href.trim();
    if h.is_empty() || h.starts_with('#') || h.starts_with("javascript:") || h.starts_with("mailto:") || h.starts_with("tel:") || h.starts_with("data:") {
        return None;
    }
    let mut u = base.join(h).ok()?;
    u.set_fragment(None);
    matches!(u.scheme(), "http" | "https").then_some(u)
}

/// Page links and asset links found in an HTML body (already resolved, in document order, de-duplicated).
pub fn extract_links(html: &str, base: &Url) -> (Vec<Url>, Vec<Url>) {
    let uniq = |re: &Regex| {
        let mut seen = HashSet::new();
        re.captures_iter(html).filter_map(|c| resolve(base, &c[1])).filter(|u| seen.insert(u.to_string())).collect::<Vec<_>>()
    };
    (uniq(&HREF), uniq(&ASSET))
}

pub fn source_map_ref(body: &str) -> Option<String> {
    let mut start = body.len().saturating_sub(600);
    while !body.is_char_boundary(start) {
        start += 1;
    }
    let tail = &body[start..];
    SOURCE_MAP.captures_iter(tail).last().map(|c| c[1].to_string())
}

/// A request that should not be sent even as a GET (it may change state on a badly built site).
pub fn risky(url: &Url) -> bool {
    RISKY_PATH.is_match(url.path())
}

/// Packages published by a source map: `node_modules/<pkg>/package.json` embedded in `sourcesContent` carries the
/// exact version; other `node_modules/<pkg>/…` sources give only a name. Returns (components, unversioned names).
pub fn packages_from_map(map_json: &str, source: &str) -> (Vec<Component>, Vec<String>) {
    static NM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"node_modules/((?:@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+)(?:@([0-9][0-9A-Za-z.+-]*))?/").unwrap());
    static PNPM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"node_modules/\.pnpm/((?:@[A-Za-z0-9._~-]+\+)?[A-Za-z0-9._~-]+)@([0-9][0-9A-Za-z.-]*)").unwrap());
    let Ok(v) = serde_json::from_str::<serde_json::Value>(map_json) else { return (vec![], vec![]) };
    let sources = v["sources"].as_array().cloned().unwrap_or_default();
    let contents = v["sourcesContent"].as_array().cloned().unwrap_or_default();
    let mut comps: BTreeMap<(String, String), Component> = BTreeMap::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    for (i, s) in sources.iter().enumerate() {
        let Some(path) = s.as_str() else { continue };
        // pnpm keeps the version in the folder name: node_modules/.pnpm/axios@0.21.1/node_modules/axios/…
        if let Some(c) = PNPM.captures(path) {
            let name = c[1].replace('+', "/");
            let ver = c[2].to_string();
            comps.insert((name.clone(), ver.clone()), Component { ecosystem: NPM.into(), name, version: ver, how: "source map path".into(), source: source.into() });
            continue;
        }
        let Some(c) = NM.captures_iter(path).last() else { continue };
        let name = c[1].to_string();
        // package.json of the package itself (not a nested one): the version is exact
        let is_pkg_json = path.ends_with(&format!("node_modules/{name}/package.json"));
        let version = if is_pkg_json {
            contents.get(i).and_then(|c| c.as_str()).and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok()).and_then(|j| j["version"].as_str().map(str::to_string))
        } else {
            c.get(2).map(|m| m.as_str().to_string()) // pnpm style `name@1.2.3`
        };
        match version {
            Some(ver) => {
                comps.insert((name.clone(), ver.clone()), Component { ecosystem: NPM.into(), name, version: ver, how: "source map package.json".into(), source: source.into() });
            }
            None => {
                names.insert(name);
            }
        }
    }
    let versioned: HashSet<&str> = comps.keys().map(|(n, _)| n.as_str()).collect();
    let unversioned = names.into_iter().filter(|n| !versioned.contains(n.as_str())).collect();
    (comps.into_values().collect(), unversioned)
}

/// Libraries commonly shipped as plain files. Banner and file-name matches are trusted only for these, because a
/// generic name (`app-1.0.0.js`) could be your own bundle and must not be mistaken for an unrelated npm package.
const KNOWN: &[&str] = &[
    "jquery", "jquery-ui", "bootstrap", "lodash", "underscore", "moment", "vue", "react", "react-dom", "angular", "backbone", "d3", "chart.js", "axios", "handlebars", "dompurify",
    "swiper", "select2", "popper.js", "datatables", "tinymce", "ckeditor", "leaflet", "three", "gsap", "video.js", "highlight.js", "marked", "mustache", "knockout", "ember", "socket.io", "alpinejs",
    "htmx.org", "jquery-validation", "jquery-migrate", "fullcalendar", "quill", "dropzone", "sweetalert2", "animejs", "lightbox2", "slick-carousel", "owl.carousel", "flatpickr", "lazysizes",
];

fn alias(name: &str) -> String {
    let n = name.to_ascii_lowercase().trim_end_matches(".js").trim_end_matches(".min").to_string();
    match n.as_str() {
        "twitter-bootstrap" => "bootstrap".into(),
        "angular.js" | "angularjs" => "angular".into(),
        "jqueryui" | "jquery.ui" => "jquery-ui".into(),
        "popper" | "popper.js" => "popper.js".into(),
        "chartjs" | "chart" => "chart.js".into(),
        "htmx" => "htmx.org".into(),
        "alpine" => "alpinejs".into(),
        "owlcarousel" | "owl-carousel" => "owl.carousel".into(),
        "video" => "video.js".into(),
        "highlight" => "highlight.js".into(),
        "socket.io-client" => "socket.io".into(),
        other => other.to_string(),
    }
}

/// Package and version from a script/stylesheet URL: CDN paths (exact) and conventional file names (known libraries only).
pub fn package_from_url(url: &str) -> Option<(String, String, &'static str)> {
    static CDN_NPM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)/(?:npm|package)/((?:@[a-z0-9._~-]+/)?[a-z0-9._~-]+)@([0-9][0-9A-Za-z.+-]*)").unwrap());
    static UNPKG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)unpkg\.com/((?:@[a-z0-9._~-]+/)?[a-z0-9._~-]+)@([0-9][0-9A-Za-z.+-]*)").unwrap());
    static CDNJS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)/ajax/libs/([a-z0-9._-]+)/([0-9]+\.[0-9]+(?:\.[0-9]+)?[0-9A-Za-z.+-]*)/").unwrap());
    static FILE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)/([a-z][a-z0-9_.]*?)[-.@_]v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.min|\.slim|\.bundle|\.esm|\.umd|\.production)*\.(?:js|css)(?:$|\?)").unwrap());
    if let Some(c) = CDN_NPM.captures(url).or_else(|| UNPKG.captures(url)) {
        return Some((c[1].to_ascii_lowercase(), c[2].to_string(), "CDN url"));
    }
    if let Some(c) = CDNJS.captures(url) {
        return Some((alias(&c[1]), c[2].to_string(), "CDN url"));
    }
    let c = FILE.captures(url)?;
    let name = alias(&c[1]);
    KNOWN.contains(&name.as_str()).then(|| (name, c[2].to_string(), "file name"))
}

/// Library banners in the first comments of a script (`/*! jQuery v3.4.1 | (c) … */`, `@license`). Known libraries only.
pub fn packages_from_banner(js: &str) -> Vec<(String, String)> {
    static BANNER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)/\*[!*]?[^\n]{0,40}?\b([a-z][a-z0-9_.-]{1,30}?)(?:\.js)?\s+(?:JavaScript\s+Library\s+)?v?([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?)").unwrap());
    let head: String = js.chars().take(MAX_JS_ANALYSED).collect();
    let mut out: BTreeSet<(String, String)> = BTreeSet::new();
    for c in BANNER.captures_iter(&head).take(400) {
        let name = alias(&c[1]);
        if KNOWN.contains(&name.as_str()) {
            out.insert((name, c[2].to_string()));
        }
        if out.len() >= 40 {
            break;
        }
    }
    out.into_iter().collect()
}

/// Where a URL is saved inside the mirror: `<root>/<host>/<path>`, sanitised so nothing can escape the folder.
pub fn mirror_path(root: &Path, url: &Url) -> PathBuf {
    let host: String = url.host_str().unwrap_or("host").chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect();
    let host = match url.port() {
        Some(p) => format!("{host}_{p}"),
        None => host,
    };
    let mut p = root.join(host);
    let segs: Vec<String> = url
        .path_segments()
        .map(|s| s.filter(|x| !x.is_empty() && *x != "." && *x != "..").map(clean_segment).collect())
        .unwrap_or_default();
    let dir_like = url.path().ends_with('/') || segs.is_empty();
    for s in &segs {
        p.push(s);
    }
    if dir_like {
        p.push("index.html");
    }
    if let Some(q) = url.query() {
        let h = Sha256::digest(q.as_bytes());
        let tag = format!("~{:02x}{:02x}{:02x}{:02x}", h[0], h[1], h[2], h[3]);
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "index.html".into());
        let named = match name.rsplit_once('.') {
            Some((stem, ext)) => format!("{stem}{tag}.{ext}"),
            None => format!("{name}{tag}"),
        };
        p.set_file_name(named);
    } else if !dir_like && p.extension().is_none() {
        p.set_extension("html");
    }
    p
}

fn clean_segment(s: &str) -> String {
    let c: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '~' | '@') { c } else { '_' }).take(100).collect();
    if c.chars().all(|c| c == '.') { "_".into() } else { c }
}

const MANIFESTS: &[&str] = &["/package.json", "/package-lock.json", "/yarn.lock", "/composer.json", "/composer.lock", "/requirements.txt", "/Gemfile.lock"];

fn looks_like_html(b: &str) -> bool {
    let t = b.trim_start().to_ascii_lowercase();
    t.starts_with("<!doctype") || t.starts_with("<html") || t.starts_with('<')
}

// ---- the crawl ----------------------------------------------------------------------------------------------

fn same_origin(a: &Url, b: &Url) -> bool {
    a.host_str() == b.host_str() && a.port_or_known_default() == b.port_or_known_default()
}

fn save(root: &Option<PathBuf>, url: &Url, body: &[u8]) -> Option<String> {
    let root = root.as_ref()?;
    let path = mirror_path(root, url);
    if !path.starts_with(root) {
        return None;
    }
    std::fs::create_dir_all(path.parent()?).ok()?;
    std::fs::write(&path, body).ok()?;
    path.strip_prefix(root).ok().map(|p| p.display().to_string())
}

/// Crawl one in-scope host. Sequential, rate-limited by the client, bounded by `opts`.
pub async fn crawl(client: &ScopedClient, entry: &HostEntry, opts: &CrawlOptions) -> CrawlReport {
    let start = entry.base_url();
    let mut rep = CrawlReport { host: entry.host.clone(), mirror_dir: opts.mirror_dir.as_ref().map(|p| p.display().to_string()), ..Default::default() };
    let mut seen: HashSet<String> = HashSet::new();
    let mut per_path: BTreeMap<String, usize> = BTreeMap::new();
    let mut queue: VecDeque<(Url, usize)> = VecDeque::new();
    let mut externals: BTreeSet<String> = BTreeSet::new();
    let mut comps: BTreeSet<Component> = BTreeSet::new();
    let mut unversioned: BTreeSet<String> = BTreeSet::new();
    let mut maps_seen: Vec<String> = Vec::new();
    let mut js_findings: Vec<Finding> = Vec::new();
    let mut js_secret_kinds: BTreeSet<String> = BTreeSet::new();
    let mut js_budget = MAX_JS_ANALYSED;
    let mirror = opts.mirror_dir.as_ref().map(|d| d.join("site"));

    seen.insert(start.to_string());
    queue.push_back((start.clone(), 0));

    // `note_asset`: package facts from any script/css URL, fetched or not (CDN urls are never fetched).
    fn note_asset(comps: &mut BTreeSet<Component>, url: &Url, from: &str) {
        if let Some((name, ver, how)) = package_from_url(url.as_str()) {
            comps.insert(Component { ecosystem: NPM.into(), name, version: ver, how: how.into(), source: from.to_string() });
        }
    }

    while let Some((url, depth)) = queue.pop_front() {
        if client.is_stopped() {
            rep.stopped = true;
            break;
        }
        if rep.pages.len() >= opts.max_pages {
            rep.notes.push(format!("stopped at {} files (the page limit); raise --max-pages to go further", opts.max_pages));
            break;
        }
        if rep.total_bytes >= opts.max_total_bytes {
            rep.notes.push("stopped: the total download limit was reached".into());
            break;
        }
        let resp = match client.get(&url, ID).await {
            Ok(r) => r,
            Err(e) => {
                rep.pages.push(Fetched { url: url.to_string(), status: 0, bytes: 0, kind: "error".into(), saved: None });
                if rep.notes.len() < 20 {
                    rep.notes.push(format!("{url}: {e}"));
                }
                continue;
            }
        };
        if !same_origin(&resp.url, &start) {
            rep.notes.push(format!("{url} redirected to {}: not followed", resp.url));
            continue;
        }
        let ctype = resp.header("content-type").map(str::to_string);
        let kind = kind_of(&resp.url, ctype.as_deref());
        rep.total_bytes += resp.body.len();
        let kind_label = format!("{kind:?}").to_ascii_lowercase();
        if resp.status != 200 || kind == Kind::Skip {
            rep.pages.push(Fetched { url: url.to_string(), status: resp.status, bytes: resp.body.len(), kind: kind_label, saved: None });
            continue;
        }
        let saved = save(&mirror, &resp.url, &resp.body);
        rep.pages.push(Fetched { url: url.to_string(), status: resp.status, bytes: resp.body.len(), kind: kind_label, saved });
        let text = resp.text();
        match kind {
            Kind::Html => {
                let (pages, assets) = extract_links(&text, &resp.url);
                for a in assets {
                    note_asset(&mut comps, &a, resp.url.path());
                    if !same_origin(&a, &start) {
                        if let Some(h) = a.host_str() {
                            externals.insert(h.to_string());
                        }
                        continue;
                    }
                    if seen.insert(a.to_string()) {
                        queue.push_back((a, depth + 1));
                    }
                }
                if depth < opts.max_depth {
                    for p in pages {
                        if !same_origin(&p, &start) {
                            if let Some(h) = p.host_str() {
                                externals.insert(h.to_string());
                            }
                            continue;
                        }
                        if risky(&p) {
                            continue;
                        }
                        let n = per_path.entry(p.path().to_string()).or_insert(0);
                        if *n >= MAX_PER_PATH_VARIANTS {
                            continue;
                        }
                        if seen.insert(p.to_string()) {
                            *n += 1;
                            queue.push_back((p, depth + 1));
                        }
                    }
                }
            }
            Kind::Js | Kind::Css => {
                for (name, ver) in packages_from_banner(&text) {
                    comps.insert(Component { ecosystem: NPM.into(), name, version: ver, how: "library banner".into(), source: resp.url.path().to_string() });
                }
                if kind == Kind::Js && js_budget > 0 {
                    let slice: String = text.chars().take(js_budget).collect();
                    js_budget = js_budget.saturating_sub(slice.len());
                    let (_, f) = crate::recon_deep::analyse_js(entry, &slice);
                    for mut x in f {
                        if js_secret_kinds.insert(x.title.clone()) {
                            x.endpoint = resp.url.path().to_string();
                            js_findings.push(x);
                        }
                    }
                }
                if opts.fetch_maps {
                    if let Some(m) = source_map_ref(&text).and_then(|r| if r.starts_with("data:") { None } else { resolve(&resp.url, &r) }) {
                        if same_origin(&m, &start) && seen.insert(m.to_string()) {
                            maps_seen.push(m.to_string());
                            queue.push_front((m, depth + 1)); // read the map next, so its packages are not lost to the page limit
                        }
                    }
                }
            }
            Kind::Map => {
                let (c, un) = packages_from_map(&text, resp.url.path());
                comps.extend(c);
                unversioned.extend(un);
            }
            _ => {}
        }
    }

    // Exposed dependency manifests: a short fixed list of paths, saved separately and parsed by the same readers
    // that `audit` uses on your own projects.
    let mut manifest_files: Vec<String> = Vec::new();
    let manifest_dir = opts.mirror_dir.as_ref().map(|d| d.join("manifests"));
    if opts.probe_manifests && !client.is_stopped() {
        if let Some(dir) = &manifest_dir {
            let _ = std::fs::remove_dir_all(dir);
            let _ = std::fs::create_dir_all(dir);
            for path in MANIFESTS {
                let Ok(u) = start.join(path) else { continue };
                if let Ok(r) = client.get(&u, ID).await {
                    let body = r.text();
                    if r.status == 200 && !r.body.is_empty() && !looks_like_html(&body) {
                        let name = path.trim_start_matches('/');
                        if std::fs::write(dir.join(name), &r.body).is_ok() {
                            manifest_files.push(name.to_string());
                        }
                    }
                }
            }
        }
    }
    let mut manifests = Discovered::default();
    if let Some(dir) = &manifest_dir {
        if !manifest_files.is_empty() {
            if let Ok(found) = crate::deps::discover(dir) {
                for f in &found.files {
                    rep.findings.push(Finding::new(
                        "crawl-manifest",
                        format!("Dependency manifest is public: {f}"),
                        Severity::Medium,
                        Tier::Passive,
                        entry.hostname(),
                        format!("/{f}"),
                        Evidence::new(format!("GET /{f}"), format!("{} package(s) with versions are readable by anyone, which tells an attacker exactly what to look up", found.packages.len()), None),
                        "Stop serving build and dependency files: keep them out of the web root.",
                    ));
                }
                manifests = found;
            }
        }
    }

    if !maps_seen.is_empty() {
        rep.findings.push(Finding::new(
            "crawl-sourcemap",
            format!("Source maps are public ({} file{})", maps_seen.len(), if maps_seen.len() == 1 { "" } else { "s" }),
            Severity::Low,
            Tier::Passive,
            entry.hostname(),
            "/",
            Evidence::new("GET (in-scope script and its .map)", format!("e.g. {}", maps_seen[0]), None),
            "Do not publish source maps to production, or restrict them; they expose your original source and its dependency list.",
        ));
    }
    rep.findings.extend(js_findings);

    rep.external_hosts = externals.into_iter().take(60).collect();
    rep.unversioned = unversioned.into_iter().collect();
    rep.packages = comps.into_iter().collect();
    // add manifest-derived packages to the visible list too
    for p in &manifests.packages {
        if let Some(v) = &p.version {
            rep.packages.push(Component { ecosystem: p.ecosystem.clone(), name: p.name.clone(), version: v.clone(), how: "exposed manifest".into(), source: p.source.clone() });
        }
    }
    rep.packages.sort();
    rep.packages.dedup_by(|a, b| a.ecosystem == b.ecosystem && a.name == b.name && a.version == b.version);
    rep.stopped |= client.is_stopped();
    if !manifest_files.is_empty() {
        rep.notes.push(format!("{} manifest file(s) exposed: {}", manifest_files.len(), manifest_files.join(", ")));
    }
    rep
}

/// Re-read the exposed manifests a crawl saved (for the audit step).
pub fn saved_manifests(mirror_dir: &Path) -> Discovered {
    let dir = mirror_dir.join("manifests");
    if !dir.is_dir() || std::fs::read_dir(&dir).map(|mut d| d.next().is_none()).unwrap_or(true) {
        return Discovered::default();
    }
    crate::deps::discover(&dir).unwrap_or_default()
}

pub fn to_text(r: &CrawlReport) -> String {
    let mut s = format!("crawl · {} · {} files · {} KB\n", r.host, r.pages.len(), r.total_bytes / 1024);
    if let Some(d) = &r.mirror_dir {
        s.push_str(&format!("  mirror     {d}\n"));
    }
    s.push_str(&format!("  packages   {}\n", r.packages.len()));
    for c in &r.packages {
        s.push_str(&format!("    {:<28} {:<12} {} · {}\n", c.name, c.version, c.how, c.source));
    }
    if !r.unversioned.is_empty() {
        s.push_str(&format!("  bundled without a version ({}): {}\n", r.unversioned.len(), r.unversioned.iter().take(20).cloned().collect::<Vec<_>>().join(", ")));
    }
    if !r.external_hosts.is_empty() {
        s.push_str(&format!("  other hosts linked (never fetched): {}\n", r.external_hosts.join(", ")));
    }
    for f in &r.findings {
        s.push_str(&format!("  [{}] {}\n", f.severity.label(), f.title));
    }
    for n in &r.notes {
        s.push_str(&format!("  note: {n}\n"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn links_are_resolved_deduplicated_and_filtered() {
        let html = r##"<a href="/a">x</a><a href="/a#top">y</a><a href="mailto:a@b">m</a><a href="javascript:void(0)">j</a><a href="https://other.test/x">o</a>
            <script src="app.js"></script><link rel="stylesheet" href="/s.css"><img src="/i.png">"##;
        let (pages, assets) = extract_links(html, &u("https://a.test/dir/page"));
        assert_eq!(pages.iter().map(Url::to_string).collect::<Vec<_>>(), vec!["https://a.test/a", "https://other.test/x"]);
        assert_eq!(assets.iter().map(Url::to_string).collect::<Vec<_>>(), vec!["https://a.test/dir/app.js", "https://a.test/s.css"]);
    }

    #[test]
    fn state_changing_looking_paths_are_never_requested() {
        for p in ["/logout", "/account/delete/5", "/Sign-Out", "/unsubscribe?x=1", "/admin/reset"] {
            assert!(risky(&u(&format!("https://a.test{p}"))), "{p}");
        }
        assert!(!risky(&u("https://a.test/blog/post")));
    }

    #[test]
    fn mirror_paths_cannot_escape_and_are_stable() {
        let root = Path::new("/m");
        for raw in ["https://a.test/../../etc/passwd", "https://a.test/%2e%2e/%2e%2e/x", "https://a.test/a/../../b"] {
            assert!(mirror_path(root, &u(raw)).starts_with("/m/a.test"), "{raw} -> {:?}", mirror_path(root, &u(raw)));
        }
        assert_eq!(mirror_path(root, &u("https://a.test/")), Path::new("/m/a.test/index.html"));
        assert_eq!(mirror_path(root, &u("https://a.test/docs/")), Path::new("/m/a.test/docs/index.html"));
        assert_eq!(mirror_path(root, &u("https://a.test/app.js")), Path::new("/m/a.test/app.js"));
        assert_eq!(mirror_path(root, &u("https://a.test/about")), Path::new("/m/a.test/about.html"));
        let q1 = mirror_path(root, &u("https://a.test/s?x=1"));
        let q2 = mirror_path(root, &u("https://a.test/s?x=2"));
        assert_ne!(q1, q2);
        assert_eq!(mirror_path(root, &u("http://a.test:8080/")), Path::new("/m/a.test_8080/index.html"));
    }

    #[test]
    fn cdn_urls_and_known_file_names_give_packages_but_own_bundles_do_not() {
        assert_eq!(package_from_url("https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js").unwrap().0, "lodash");
        assert_eq!(package_from_url("https://cdn.jsdelivr.net/npm/@popperjs/core@2.9.1/dist/umd/popper.min.js").unwrap().1, "2.9.1");
        assert_eq!(package_from_url("https://unpkg.com/react@17.0.2/umd/react.production.min.js").unwrap(), ("react".into(), "17.0.2".into(), "CDN url"));
        assert_eq!(package_from_url("https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/4.3.1/js/bootstrap.min.js").unwrap().0, "bootstrap");
        let j = package_from_url("/wp-includes/js/jquery/jquery-3.4.1.min.js?ver=3.4.1").unwrap();
        assert_eq!((j.0.as_str(), j.1.as_str()), ("jquery", "3.4.1"));
        assert!(package_from_url("/static/app-1.2.3.min.js").is_none(), "an unknown name is your own bundle, not an npm package");
        assert!(package_from_url("/static/main.4f1c9a.js").is_none());
    }

    #[test]
    fn banners_name_known_libraries_with_versions() {
        let js = "/*! jQuery v3.4.1 | (c) JS Foundation */ !function(){}();\n/** @license React v17.0.2 */\n/*! Copyright 2019 Acme Corp 1.0.0 */";
        let b = packages_from_banner(js);
        assert!(b.contains(&("jquery".into(), "3.4.1".into())), "{b:?}");
        assert!(b.iter().all(|(n, _)| n != "acme"), "{b:?}");
    }

    #[test]
    fn source_maps_give_exact_versions_from_embedded_package_json() {
        let map = r#"{"version":3,"sources":["webpack:///./node_modules/lodash/package.json","webpack:///./node_modules/lodash/lodash.js","webpack:///./node_modules/left-pad/index.js","webpack:///./node_modules/.pnpm/axios@0.21.1/node_modules/axios/index.js","webpack:///./src/app.js"],
            "sourcesContent":["{\"name\":\"lodash\",\"version\":\"4.17.15\"}","x","y","z","w"]}"#;
        let (c, un) = packages_from_map(map, "/a.js.map");
        let got: Vec<(String, String)> = c.iter().map(|x| (x.name.clone(), x.version.clone())).collect();
        assert!(got.contains(&("lodash".into(), "4.17.15".into())), "{got:?}");
        assert!(got.contains(&("axios".into(), "0.21.1".into())), "{got:?}");
        assert_eq!(un, vec!["left-pad".to_string()]);
    }

    #[test]
    fn kinds_skip_binaries_and_follow_content_type() {
        assert_eq!(kind_of(&u("https://a.test/x.png"), None), Kind::Skip);
        assert_eq!(kind_of(&u("https://a.test/x.js"), None), Kind::Js);
        assert_eq!(kind_of(&u("https://a.test/x"), Some("text/html; charset=utf-8")), Kind::Html);
        assert_eq!(kind_of(&u("https://a.test/x"), Some("application/octet-stream")), Kind::Skip);
    }

    #[test]
    fn source_map_reference_is_read_from_the_end_of_the_file() {
        assert_eq!(source_map_ref("var a=1;\n//# sourceMappingURL=app.js.map").as_deref(), Some("app.js.map"));
        assert!(source_map_ref("var a=1;").is_none());
    }
}
