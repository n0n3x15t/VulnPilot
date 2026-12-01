//! `api-auth-missing` (active tier): GET common admin/API paths with no session. A 200 that returns structured
//! data (a JSON array of records, or a list with a record count) means the endpoint needs no login. Read-only:
//! it only looks at the shape of the answer. Evidence names the fields and counts the records; it never
//! reproduces a value.

use async_trait::async_trait;

use super::endpoint_of;
use crate::check::{Check, CheckContext};
use crate::model::{Evidence, Finding, Severity, Tier};

pub struct ApiAuthMissing;

pub const ID: &str = "api-auth-missing";

const PATHS: &[&str] = &[
    "/api/users", "/api/user", "/api/v1/users", "/api/v1/accounts", "/api/contacts", "/api/customers", "/api/orders", "/api/accounts", "/api/admin",
    "/api/admin/users", "/api/config", "/api/settings", "/api/export", "/admin/api/users", "/rest/users", "/users.json",
];

const LIST_KEYS: &[&str] = &["data", "items", "results", "users", "records", "rows", "list", "content", "entries", "contacts", "customers", "orders", "accounts"];
const COUNT_KEYS: &[&str] = &["count", "total", "totalcount", "total_count", "totalrecords", "total_records"];
const SENSITIVE: &[&str] = &["password", "passwd", "secret", "token", "api_key", "apikey", "ssn", "card", "dob", "email", "phone", "address", "salary"];

#[derive(Debug, PartialEq, Eq)]
pub struct Exposure {
    pub records: usize,
    pub fields: Vec<String>,
    pub sensitive_fields: Vec<String>,
}

fn fields_of(v: &serde_json::Value) -> Vec<String> {
    v.as_object().map(|o| o.keys().take(10).cloned().collect()).unwrap_or_default()
}

/// Does this body look like a list of records? Returns the record count and field NAMES only.
pub fn analyze(body: &str) -> Option<Exposure> {
    let v: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    let (records, sample): (usize, serde_json::Value) = match &v {
        serde_json::Value::Array(a) if a.iter().any(|x| x.is_object()) => (a.len(), a.iter().find(|x| x.is_object()).cloned().unwrap_or_default()),
        serde_json::Value::Object(o) => {
            // an error-shaped answer is not data
            let keys: Vec<String> = o.keys().map(|k| k.to_ascii_lowercase()).collect();
            if keys.iter().all(|k| ["error", "message", "detail", "status", "code", "errors", "success", "statuscode"].contains(&k.as_str())) {
                return None;
            }
            if let Some(list) = o.iter().find_map(|(k, v)| (LIST_KEYS.contains(&k.to_ascii_lowercase().as_str())).then_some(v).and_then(|v| v.as_array())) {
                if !list.iter().any(|x| x.is_object()) {
                    return None;
                }
                (list.len(), list.iter().find(|x| x.is_object()).cloned().unwrap_or_default())
            } else {
                let n = o.iter().find_map(|(k, v)| COUNT_KEYS.contains(&k.to_ascii_lowercase().as_str()).then(|| v.as_u64()).flatten()).filter(|n| *n > 0)?;
                (n as usize, serde_json::Value::Object(o.clone()))
            }
        }
        _ => return None,
    };
    if records == 0 {
        return None;
    }
    let fields = fields_of(&sample);
    let sensitive_fields = fields.iter().filter(|f| SENSITIVE.iter().any(|s| f.to_ascii_lowercase().contains(s))).cloned().collect();
    Some(Exposure { records, fields, sensitive_fields })
}

#[async_trait]
impl Check for ApiAuthMissing {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Active
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for path in PATHS {
            if ctx.client.is_stopped() {
                break;
            }
            let url = ctx.url(path);
            // our client keeps no cookies and sends no credentials: this is "without a session"
            let r = match ctx.client.get(&url, ID).await {
                Ok(r) => r,
                Err(e) => {
                    ctx.warn(ID, format!("GET {path} failed: {e}"));
                    continue;
                }
            };
            if r.status != 200 {
                continue;
            }
            ctx.signal("api");
            let Some(x) = analyze(&r.text()) else { continue };
            let mut note = format!("Anonymous request returned HTTP 200 with {} record(s); fields: {}.", x.records, x.fields.join(", "));
            if !x.sensitive_fields.is_empty() {
                note.push_str(&format!(" Sensitive-looking fields: {}.", x.sensitive_fields.join(", ")));
            }
            note.push_str(" Values are not reproduced here.");
            findings.push(Finding::new(
                ID,
                "Unauthenticated API endpoint returns data",
                Severity::High,
                Tier::Active,
                ctx.host_name(),
                endpoint_of(&url),
                Evidence::new(format!("GET {url} (no session)"), note, None),
                "Require authentication and per-object authorization on every API route (default-deny middleware, not per-route opt-in), \
                 return 401/403 for anonymous callers, and add a test that walks the route table asserting anonymous access is refused. \
                 If the data was publicly readable, review access logs for bulk reads and rotate anything sensitive it exposed.",
            ));
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arrays_of_records_are_exposures_and_only_field_names_are_kept() {
        let e = analyze(r#"[{"id":1,"name":"Ada","email":"ada@example.invalid"},{"id":2,"name":"Bob"}]"#).unwrap();
        assert_eq!(e.records, 2);
        assert_eq!(e.fields, vec!["email", "id", "name"], "field names (sorted by serde_json) are kept; values never are");
        assert_eq!(e.sensitive_fields, vec!["email"]);
    }

    #[test]
    fn wrapped_lists_and_counts() {
        assert_eq!(analyze(r#"{"data":[{"id":1}],"page":1}"#).unwrap().records, 1);
        assert_eq!(analyze(r#"{"results":[{"id":1},{"id":2},{"id":3}]}"#).unwrap().records, 3);
        assert_eq!(analyze(r#"{"total":42,"page":1}"#).unwrap().records, 42);
    }

    #[test]
    fn errors_empty_lists_html_and_scalars_are_not_exposures() {
        assert!(analyze(r#"{"error":"unauthorized"}"#).is_none());
        assert!(analyze(r#"{"message":"Forbidden","status":403}"#).is_none());
        assert!(analyze("[]").is_none());
        assert!(analyze(r#"{"data":[]}"#).is_none());
        assert!(analyze(r#"{"data":[1,2,3]}"#).is_none(), "a list of scalars is not records");
        assert!(analyze("<html>login</html>").is_none());
        assert!(analyze("[1,2,3]").is_none());
        assert!(analyze(r#"{"total":0}"#).is_none());
        assert!(analyze(r#"{"ok":true}"#).is_none());
    }
}
