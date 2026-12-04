//! Crawl end to end against a tiny local site: scoped, GET-only, never leaves the host, saves a mirror.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vulnpilot_core::crawl::CrawlOptions;
use vulnpilot_core::pipeline::{run_crawl, CrawlRequest};
use vulnpilot_core::scope::Scope;

const HOME: &str = r#"<html><body>
<a href="/about">about</a> <a href="/logout">logout</a> <a href="/account/delete/3">delete</a> <a href="https://other.test/x">other</a>
<script src="/app.js"></script>
<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js"></script>
<img src="/logo.png"></body></html>"#;
const MAP: &str = r#"{"version":3,"sources":["webpack:///./node_modules/moment/package.json","webpack:///./src/app.js"],"sourcesContent":["{\"name\":\"moment\",\"version\":\"2.29.1\"}","x"]}"#;

async fn site(seen: Arc<Mutex<Vec<String>>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { break };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let line = req.lines().next().unwrap_or("").to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                seen.lock().unwrap().push(format!("{} {}", line.split_whitespace().next().unwrap_or(""), path));
                let (status, ctype, body) = match path.as_str() {
                    "/" => (200, "text/html", HOME.to_string()),
                    "/about" => (200, "text/html", "<html><a href=\"/\">home</a> about</html>".to_string()),
                    "/app.js" => (200, "application/javascript", "/*! jQuery v3.4.1 | (c) JS Foundation */\n!function(){}();\n//# sourceMappingURL=app.js.map".to_string()),
                    "/app.js.map" => (200, "application/json", MAP.to_string()),
                    "/package.json" => (200, "application/json", r#"{"name":"site","dependencies":{"express":"4.17.1"}}"#.to_string()),
                    _ => (404, "text/plain", "no".to_string()),
                };
                let resp = format!("HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn crawl_mirrors_the_site_finds_packages_and_stays_on_host_and_get_only() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let port = site(seen.clone()).await;
    let host = format!("127.0.0.1:{port}");
    let scope = Scope::from_yaml_str(&format!("rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {host}\n    scheme: http\n")).unwrap();
    let dir = std::env::temp_dir().join(format!("vp-crawl-{}-{port}", std::process::id()));
    let log = dir.join("audit.log");
    let _ = std::fs::remove_dir_all(&dir);
    let out = run_crawl(CrawlRequest {
        scope,
        host: host.clone(),
        options: CrawlOptions { mirror_dir: Some(dir.join("mirror")), ..Default::default() },
        audit_log: log.clone(),
        token_path: dir.join("no-tokens.json"),
        stop: Default::default(),
        resolver: None,
        audit: None,
    })
    .await
    .unwrap();
    let r = out.report;

    // everything requested was a GET on this host; nothing state-changing-looking was touched
    let reqs = seen.lock().unwrap().clone();
    assert!(reqs.iter().all(|r| r.starts_with("GET ")), "{reqs:?}");
    assert!(!reqs.iter().any(|r| r.contains("logout") || r.contains("delete")), "{reqs:?}");
    assert!(!reqs.iter().any(|r| r.contains("logo.png")), "images are not downloaded: {reqs:?}");
    assert!(r.external_hosts.contains(&"other.test".to_string()) && r.external_hosts.contains(&"cdn.jsdelivr.net".to_string()), "{:?}", r.external_hosts);
    let logged = std::fs::read_to_string(&log).unwrap();
    assert!(!logged.contains("other.test") && !logged.contains("jsdelivr"), "off-host links must never be requested:\n{logged}");

    // packages: banner, CDN url (never fetched), source-map package.json, exposed manifest
    let has = |n: &str, v: &str| r.packages.iter().any(|c| c.name == n && c.version == v);
    assert!(has("jquery", "3.4.1"), "{:?}", r.packages);
    assert!(has("lodash", "4.17.15"), "{:?}", r.packages);
    assert!(has("moment", "2.29.1"), "{:?}", r.packages);
    assert!(r.packages.iter().any(|c| c.name == "express" && c.how == "exposed manifest"), "{:?}", r.packages);
    assert!(r.findings.iter().any(|f| f.check_id == "crawl-manifest"));
    assert!(r.findings.iter().any(|f| f.check_id == "crawl-sourcemap"));

    // the mirror holds the text files
    assert!(dir.join("mirror/site").join(host.replace(':', "_")).join("index.html").is_file());
    assert!(dir.join("mirror/site").join(host.replace(':', "_")).join("app.js").is_file());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn crawled_packages_are_saved_as_an_audit_of_the_site() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let port = site(seen).await;
    let host = format!("127.0.0.1:{port}");
    let scope = Scope::from_yaml_str(&format!("rate_limit_per_sec: 300\nrequire_ownership_proof: false\nhosts:\n  - host: {host}\n    scheme: http\n")).unwrap();
    let dir = std::env::temp_dir().join(format!("vp-crawl-audit-{}-{port}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = run_crawl(CrawlRequest {
        scope,
        host: host.clone(),
        options: CrawlOptions { mirror_dir: Some(dir.join("mirror")), ..Default::default() },
        audit_log: dir.join("audit.log"),
        token_path: dir.join("no-tokens.json"),
        stop: Default::default(),
        resolver: None,
        // offline: only the local cache is used, so this never touches the vulnerability feeds
        audit: Some(vulnpilot_core::pipeline::CrawlAudit { db_path: dir.join("v.db"), config_dir: dir.clone(), offline: true }),
    })
    .await
    .unwrap();
    // the crawled packages went through the same audit as `audit` (offline here: nothing is looked up, the scan is still saved)
    assert!(out.audit_scan_id.is_some(), "{:?}", out.audit_notes);
    assert!(out.report.packages.len() >= 4);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn crawl_refuses_hosts_outside_the_scope_file() {
    let scope = Scope::from_yaml_str("hosts:\n  - host: a.example.invalid\n    scheme: https\n").unwrap();
    let e = run_crawl(CrawlRequest { scope, host: "other.example.invalid".into(), options: Default::default(), audit_log: std::env::temp_dir().join("vp-crawl-x.log"), token_path: std::env::temp_dir().join("vp-none.json"), stop: Default::default(), resolver: None, audit: None }).await.err().unwrap();
    assert!(e.to_string().contains("not in the scope file"), "{e}");
}
