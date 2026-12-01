//! A local stand-in for the data feeds (CISA KEV, OSV, FIRST EPSS and the package registries), shaped like
//! the real responses, so audits, `sync` and `kev` can be tested end to end without touching the internet.
//! Fixtures use clearly fake IDs (`GHSA-test-…`, `CVE-2099-…`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Router;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

#[derive(Default)]
pub struct FeedState {
    pub kev_json: Mutex<String>,
    pub vulns: Mutex<HashMap<(String, String, String), Vec<Value>>>,
    pub epss: Mutex<HashMap<String, f64>>,
    pub latest: Mutex<HashMap<(String, String), String>>,
    pub outage: AtomicBool,
    pub kev_calls: AtomicUsize,
    pub osv_batch_calls: AtomicUsize,
    pub osv_query_calls: AtomicUsize,
    pub epss_calls: AtomicUsize,
    pub registry_calls: AtomicUsize,
    /// `eco/name@version` of every full OSV query, in order.
    pub osv_queried: Mutex<Vec<String>>,
}

pub struct FeedMock {
    pub addr: SocketAddr,
    pub state: Arc<FeedState>,
    handle: JoinHandle<()>,
}

impl Drop for FeedMock {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl FeedMock {
    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.addr.port(), path)
    }
    pub fn set_kev(&self, json: &str) {
        *self.state.kev_json.lock().unwrap() = json.to_string();
    }
    /// Register a vulnerability record returned for `eco/name@version`.
    pub fn add_vuln(&self, eco: &str, name: &str, version: &str, vuln: Value) {
        self.state.vulns.lock().unwrap().entry((eco.into(), name.into(), version.into())).or_default().push(vuln);
    }
    pub fn clear_vulns(&self) {
        self.state.vulns.lock().unwrap().clear();
    }
    pub fn set_epss(&self, cve: &str, score: f64) {
        self.state.epss.lock().unwrap().insert(cve.to_string(), score);
    }
    pub fn set_latest(&self, eco: &str, name: &str, version: &str) {
        self.state.latest.lock().unwrap().insert((eco.into(), name.into()), version.into());
    }
    pub fn set_outage(&self, on: bool) {
        self.state.outage.store(on, Ordering::SeqCst);
    }
    pub fn n(&self, which: &str) -> usize {
        let s = &self.state;
        match which {
            "kev" => &s.kev_calls,
            "osv_batch" => &s.osv_batch_calls,
            "osv_query" => &s.osv_query_calls,
            "epss" => &s.epss_calls,
            _ => &s.registry_calls,
        }
        .load(Ordering::SeqCst)
    }
    pub fn osv_queried(&self) -> Vec<String> {
        self.state.osv_queried.lock().unwrap().clone()
    }
}

/// A KEV catalog document with the given `(cve, vendor, product, date_added, due_date)` rows.
pub fn kev_catalog(rows: &[(&str, &str, &str, &str, &str)]) -> String {
    let v: Vec<Value> = rows
        .iter()
        .map(|(cve, vendor, product, added, due)| {
            json!({
                "cveID": cve, "vendorProject": vendor, "product": product,
                "vulnerabilityName": format!("{product} vulnerability"), "dateAdded": added,
                "shortDescription": "Fixture entry.", "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": due, "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": [], "forensicTriage": "No"
            })
        })
        .collect();
    json!({"title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "test", "count": v.len(), "vulnerabilities": v}).to_string()
}

/// An OSV record in the real shape: `affected[]` for the given package, plus an unrelated package of the
/// same name root (real records list many, so clients must filter).
pub fn osv_vuln(id: &str, cve: Option<&str>, eco: &str, name: &str, introduced: &str, fixed: Option<&str>, severity: &str) -> Value {
    let mut events = vec![json!({"introduced": introduced})];
    if let Some(f) = fixed {
        events.push(json!({"fixed": f}));
    }
    json!({
        "id": id,
        "aliases": cve.map(|c| vec![c]).unwrap_or_default(),
        "summary": format!("Fixture advisory {id} in {name}"),
        "modified": "2026-01-01T00:00:00Z",
        "published": "2025-01-01T00:00:00Z",
        "database_specific": {"severity": severity},
        "affected": [
            {"package": {"name": name, "ecosystem": eco}, "ranges": [{"type": "SEMVER", "events": events}]},
            {"package": {"name": format!("{name}-unrelated"), "ecosystem": eco}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "99.0.0"}]}]}
        ]
    })
}

fn respond(status: StatusCode, ct: &str, body: impl Into<Body>) -> Response {
    let mut r = Response::new(body.into());
    *r.status_mut() = status;
    r.headers_mut().insert("content-type", ct.parse().unwrap());
    r
}

fn not_found() -> Response {
    respond(StatusCode::NOT_FOUND, "text/plain", "not found")
}

fn decode(s: &str) -> String {
    s.replace("%2F", "/").replace("%2f", "/").replace("%40", "@")
}

async fn handle(State(st): State<Arc<FeedState>>, req: Request) -> Response {
    if st.outage.load(Ordering::SeqCst) {
        return respond(StatusCode::SERVICE_UNAVAILABLE, "text/plain", "down");
    }
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let body_bytes = axum::body::to_bytes(req.into_body(), 8 * 1024 * 1024).await.unwrap_or_default();
    let body: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
    let json_ok = |v: Value| respond(StatusCode::OK, "application/json", v.to_string());

    match (method.as_str(), path.as_str()) {
        ("GET", "/kev.json") => {
            st.kev_calls.fetch_add(1, Ordering::SeqCst);
            respond(StatusCode::OK, "application/json", st.kev_json.lock().unwrap().clone())
        }
        ("POST", "/v1/querybatch") => {
            st.osv_batch_calls.fetch_add(1, Ordering::SeqCst);
            let vulns = st.vulns.lock().unwrap();
            let results: Vec<Value> = body["queries"]
                .as_array()
                .map(|qs| {
                    qs.iter()
                        .map(|q| {
                            let key = (
                                q["package"]["ecosystem"].as_str().unwrap_or("").to_string(),
                                q["package"]["name"].as_str().unwrap_or("").to_string(),
                                q["version"].as_str().unwrap_or("").to_string(),
                            );
                            match vulns.get(&key) {
                                Some(v) if !v.is_empty() => json!({"vulns": v.iter().map(|x| json!({"id": x["id"], "modified": x["modified"]})).collect::<Vec<_>>()}),
                                _ => json!({}),
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            json_ok(json!({"results": results}))
        }
        ("POST", "/v1/query") => {
            st.osv_query_calls.fetch_add(1, Ordering::SeqCst);
            let key = (
                body["package"]["ecosystem"].as_str().unwrap_or("").to_string(),
                body["package"]["name"].as_str().unwrap_or("").to_string(),
                body["version"].as_str().unwrap_or("").to_string(),
            );
            st.osv_queried.lock().unwrap().push(format!("{}/{}@{}", key.0, key.1, key.2));
            let v = st.vulns.lock().unwrap().get(&key).cloned().unwrap_or_default();
            json_ok(if v.is_empty() { json!({}) } else { json!({"vulns": v}) })
        }
        ("GET", "/epss") => {
            st.epss_calls.fetch_add(1, Ordering::SeqCst);
            let cves = query.strip_prefix("cve=").unwrap_or("");
            let map = st.epss.lock().unwrap();
            let data: Vec<Value> = cves
                .split(',')
                .filter_map(|c| map.get(c).map(|s| json!({"cve": c, "epss": format!("{s:.9}"), "percentile": "0.500000000", "date": "2026-12-01"})))
                .collect();
            json_ok(json!({"status": "OK", "status-code": 200, "version": "1.0", "total": data.len(), "offset": 0, "limit": 100, "data": data}))
        }
        ("GET", p) if p.starts_with("/npm/") && p.ends_with("/latest") => {
            st.registry_calls.fetch_add(1, Ordering::SeqCst);
            let name = decode(&p["/npm/".len()..p.len() - "/latest".len()]);
            match st.latest.lock().unwrap().get(&("npm".into(), name.clone())) {
                Some(v) => json_ok(json!({"name": name, "version": v})),
                None => not_found(),
            }
        }
        ("GET", p) if p.starts_with("/pypi/pypi/") && p.ends_with("/json") => {
            st.registry_calls.fetch_add(1, Ordering::SeqCst);
            let name = p["/pypi/pypi/".len()..p.len() - "/json".len()].to_string();
            match st.latest.lock().unwrap().get(&("PyPI".into(), name)) {
                Some(v) => json_ok(json!({"info": {"version": v}, "releases": {}})),
                None => not_found(),
            }
        }
        ("GET", p) if p.starts_with("/crates/") => {
            st.registry_calls.fetch_add(1, Ordering::SeqCst);
            let name = p.rsplit('/').next().unwrap_or("").to_string();
            match st.latest.lock().unwrap().get(&("crates.io".into(), name.clone())) {
                Some(v) => respond(
                    StatusCode::OK,
                    "text/plain",
                    format!(
                        "{}\n{}\n{}\n",
                        json!({"name": name, "vers": "0.0.1", "yanked": false}),
                        json!({"name": name, "vers": format!("{v}-beta.1"), "yanked": false}),
                        json!({"name": name, "vers": v, "yanked": false})
                    ),
                ),
                None => not_found(),
            }
        }
        ("GET", p) if p.starts_with("/go/") && p.ends_with("/@latest") => {
            st.registry_calls.fetch_add(1, Ordering::SeqCst);
            // undo the Go module-path case encoding (`!b` -> `B`)
            let enc = &p["/go/".len()..p.len() - "/@latest".len()];
            let mut module = String::new();
            let mut up = false;
            for c in enc.chars() {
                if c == '!' { up = true } else { module.push(if up { c.to_ascii_uppercase() } else { c }); up = false }
            }
            match st.latest.lock().unwrap().get(&("Go".into(), module)) {
                Some(v) => json_ok(json!({"Version": format!("v{v}"), "Time": "2026-01-01T00:00:00Z"})),
                None => not_found(),
            }
        }
        ("GET", p) if p.starts_with("/gems/api/v1/gems/") && p.ends_with(".json") => {
            st.registry_calls.fetch_add(1, Ordering::SeqCst);
            let name = p["/gems/api/v1/gems/".len()..p.len() - ".json".len()].to_string();
            match st.latest.lock().unwrap().get(&("RubyGems".into(), name.clone())) {
                Some(v) => json_ok(json!({"name": name, "version": v})),
                None => not_found(),
            }
        }
        ("GET", p) if p.starts_with("/packagist/p2/") && p.ends_with(".json") => {
            st.registry_calls.fetch_add(1, Ordering::SeqCst);
            let name = p["/packagist/p2/".len()..p.len() - ".json".len()].to_string();
            match st.latest.lock().unwrap().get(&("Packagist".into(), name.clone())) {
                Some(v) => json_ok(json!({"packages": {name: [{"version": "dev-main"}, {"version": format!("v{v}")}, {"version": "0.0.1"}]}})),
                None => not_found(),
            }
        }
        _ => not_found(),
    }
}

pub async fn spawn_feeds() -> FeedMock {
    let state = Arc::new(FeedState::default());
    *state.kev_json.lock().unwrap() = kev_catalog(&[("CVE-2099-0001", "Acme", "Widget", "2026-01-01", "2026-01-22")]);
    let app = Router::new().fallback(handle).with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    FeedMock { addr, state, handle }
}
