//! HAR (HTTP Archive) import and export for Traffic captures — both fully offline.
//!
//! * **Export** turns the (already redacted) captures into a standard HAR file you can open in another tool.
//! * **Import** reads a HAR you saved from your browser's DevTools and analyses it the same way the live proxy
//!   does — **without running the proxy at all**. Imported exchanges are filtered to the scope file first (an
//!   out-of-scope request in the HAR is dropped, never analysed or stored), then redacted (a DevTools HAR is
//!   raw), then passed through the same passive checks. So you can review traffic you captured elsewhere under
//!   the same scope and redaction guarantees.

use anyhow::{Context, Result};
use serde_json::{json, Value};
use url::Url;

use super::analyse::{self, content_kind, Exchange};
use super::capture::{redact_body, redact_header, Entry};
use crate::scope::Scope;

/// Serialise captures to a HAR 1.2 document. Headers and bodies are whatever is stored (already redacted).
pub fn export(entries: &[Entry]) -> String {
    let har_entries: Vec<Value> = entries
        .iter()
        .map(|e| {
            let url = format!("{}://{}{}", e.scheme, e.site(), e.path);
            let req_headers: Vec<Value> = e.req_headers.iter().map(|(n, v)| json!({ "name": n, "value": v })).collect();
            let resp_headers: Vec<Value> = e.resp_headers.iter().map(|(n, v)| json!({ "name": n, "value": v })).collect();
            let mime = e.resp_headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone()).unwrap_or_default();
            json!({
                "startedDateTime": e.at,
                "time": e.duration_ms,
                "request": {
                    "method": e.method,
                    "url": url,
                    "httpVersion": "HTTP/1.1",
                    "headers": req_headers,
                    "queryString": [],
                    "cookies": [],
                    "headersSize": -1,
                    "bodySize": e.req_body.as_ref().map(|b| b.len() as i64).unwrap_or(-1),
                    "postData": e.req_body.as_ref().map(|b| json!({ "mimeType": "", "text": b })).unwrap_or(Value::Null),
                },
                "response": {
                    "status": e.status,
                    "statusText": "",
                    "httpVersion": "HTTP/1.1",
                    "headers": resp_headers,
                    "cookies": [],
                    "content": { "size": e.resp_size, "mimeType": mime, "text": e.resp_body.clone().unwrap_or_default() },
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": e.resp_size as i64,
                },
                "cache": {},
                "timings": { "send": 0, "wait": e.duration_ms, "receive": 0 },
            })
        })
        .collect();
    let doc = json!({ "log": { "version": "1.2", "creator": { "name": "VulnPilot", "version": "1" }, "entries": har_entries } });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into())
}

fn headers_of(v: &Value) -> Vec<(String, String)> {
    v.get("headers")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|h| Some((h.get("name")?.as_str()?.to_string(), h.get("value")?.as_str()?.to_string()))).collect())
        .unwrap_or_default()
}

/// Parse and analyse a HAR document. Only in-scope exchanges are kept; headers and bodies are redacted before
/// storage, and each exchange is passed through the passive checks. Returns the entries (ids start at 1).
pub fn import(har: &str, scope: &Scope) -> Result<Vec<Entry>> {
    let doc: Value = serde_json::from_str(har).context("not a valid HAR (JSON) file")?;
    let raw = doc.get("log").and_then(|l| l.get("entries")).and_then(Value::as_array).context("HAR has no log.entries array")?;

    let mut out = Vec::new();
    let mut id = 0u64;
    for item in raw {
        let (Some(req), Some(resp)) = (item.get("request"), item.get("response")) else { continue };
        let Some(url_s) = req.get("url").and_then(Value::as_str) else { continue };
        let Ok(url) = Url::parse(url_s) else { continue };
        // scope gate: drop anything not in the scope file (never analysed or stored)
        if !scope.hosts.iter().any(|h| h.matches(&url)) {
            continue;
        }
        let method = req.get("method").and_then(Value::as_str).unwrap_or("GET").to_string();
        let status = resp.get("status").and_then(Value::as_u64).unwrap_or(0) as u16;
        let scheme = url.scheme().to_string();
        let host = url.host_str().unwrap_or("").to_string();
        let port = url.port_or_known_default().unwrap_or(if scheme == "https" { 443 } else { 80 });
        let path = { let mut p = url.path().to_string(); if let Some(q) = url.query() { p.push('?'); p.push_str(q); } p };

        // redact raw DevTools headers/bodies before anything is kept
        let req_headers: Vec<(String, String)> = headers_of(req).into_iter().map(|(n, v)| (n.clone(), redact_header(&n, &v))).collect();
        let resp_headers_raw = headers_of(resp);
        let resp_headers: Vec<(String, String)> = resp_headers_raw.iter().map(|(n, v)| (n.clone(), redact_header(n, v))).collect();
        let ct = resp_headers_raw.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone()).unwrap_or_default();
        let req_ct = headers_of(req).iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone()).unwrap_or_default();

        let resp_body_raw = resp.get("content").and_then(|c| c.get("text")).and_then(Value::as_str).unwrap_or("");
        let req_body_raw = req.get("postData").and_then(|p| p.get("text")).and_then(Value::as_str).unwrap_or("");
        let resp_size = resp.get("content").and_then(|c| c.get("size")).and_then(Value::as_u64).unwrap_or(resp_body_raw.len() as u64);

        // analyse BEFORE redaction loses structure? No: analyse on the redacted body matches the live proxy,
        // which analyses what it stores. (Secrets are flagged by header/body presence, not their value.)
        let kind = content_kind(&ct, &path).to_string();
        let resp_body = (!resp_body_raw.is_empty()).then(|| redact_body(resp_body_raw, &ct));
        let req_body = (!req_body_raw.is_empty()).then(|| redact_body(req_body_raw, &req_ct));

        let issues = analyse::analyse(&Exchange {
            method: &method,
            scheme: &scheme,
            host: &host,
            path: &path,
            status,
            req_headers: &req_headers,
            resp_headers: &resp_headers,
            body: resp_body.as_deref(),
        });

        id += 1;
        out.push(Entry {
            id,
            at: item.get("startedDateTime").and_then(Value::as_str).unwrap_or("").to_string(),
            method,
            scheme,
            host,
            port,
            path,
            status,
            kind,
            duration_ms: item.get("time").and_then(Value::as_u64).unwrap_or(0),
            req_headers,
            req_body,
            resp_headers,
            resp_body,
            resp_size,
            body_note: None,
            issues,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope::from_yaml_str("rate_limit_per_sec: 1\nrequire_ownership_proof: false\nhosts:\n  - host: app.example.com\n    scheme: https\n").unwrap()
    }

    const HAR: &str = r#"{"log":{"version":"1.2","entries":[
      {"startedDateTime":"2026-01-01T00:00:00Z","time":42,
       "request":{"method":"GET","url":"https://app.example.com/api/me","headers":[{"name":"Cookie","value":"session=supersecret; theme=dark"}]},
       "response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"},{"name":"Set-Cookie","value":"session=abc123; HttpOnly"}],"content":{"size":40,"mimeType":"application/json","text":"{\"password\":\"hunter2\",\"ok\":true}"}}},
      {"startedDateTime":"2026-01-01T00:00:01Z","time":10,
       "request":{"method":"GET","url":"https://tracker.evil.test/collect","headers":[]},
       "response":{"status":200,"headers":[],"content":{"size":2,"mimeType":"text/plain","text":"ok"}}}
    ]}}"#;

    #[test]
    fn import_keeps_only_in_scope_and_redacts() {
        let entries = import(HAR, &scope()).unwrap();
        assert_eq!(entries.len(), 1, "the out-of-scope tracker request is dropped");
        let e = &entries[0];
        assert_eq!(e.host, "app.example.com");
        // cookie value redacted in the request header
        let cookie = e.req_headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("cookie")).unwrap();
        assert!(cookie.1.contains("session=[redacted]") && !cookie.1.contains("supersecret"));
        // body secret redacted
        assert!(!e.resp_body.as_deref().unwrap_or("").contains("hunter2"), "password value redacted");
    }

    #[test]
    fn export_then_import_roundtrips_in_scope_entries() {
        let entries = import(HAR, &scope()).unwrap();
        let har = export(&entries);
        let again = import(&har, &scope()).unwrap();
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].path, "/api/me");
    }

    #[test]
    fn bad_input_is_an_error_not_a_panic() {
        assert!(import("not json", &scope()).is_err());
        assert!(import("{}", &scope()).is_err());
    }
}
