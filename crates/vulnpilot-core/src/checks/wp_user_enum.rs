//! `wp-user-enum`: GET `/?rest_route=/wp/v2/users` and `/?author=1`. If usernames come back, flag Low.
//! Usernames are masked in evidence (`a***n`): enough to recognize, not enough to harvest.

use async_trait::async_trait;

use crate::check::{Check, CheckContext};
use crate::model::{Evidence, Finding, Severity, Tier};
use crate::util::mask;

pub struct WpUserEnum;

pub const ID: &str = "wp-user-enum";

/// Usernames (`slug`) from a WP REST users response.
pub fn parse_rest_users(body: &str) -> Vec<String> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(body) else { return vec![] };
    items
        .iter()
        .filter(|u| u.get("id").is_some())
        .filter_map(|u| u.get("slug").and_then(|s| s.as_str()).map(String::from))
        .collect()
}

/// `/author/<name>/` -> `<name>`.
pub fn author_from_path(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/author/")?;
    let name = rest.split('/').next()?;
    (!name.is_empty()).then(|| name.to_string())
}

#[async_trait]
impl Check for WpUserEnum {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Passive
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        let rest = ctx.url("/?rest_route=/wp/v2/users");
        match ctx.client.get(&rest, ID).await {
            Ok(r) if r.status == 200 => {
                let users = parse_rest_users(&r.text());
                if !users.is_empty() {
                    ctx.signal("wordpress");
                    let shown: Vec<String> = users.iter().take(3).map(|u| mask(u)).collect();
                    findings.push(Finding::new(
                        ID,
                        "WordPress REST API lists user accounts",
                        Severity::Low,
                        Tier::Passive,
                        ctx.host_name(),
                        "/?rest_route=/wp/v2/users",
                        Evidence::new(
                            format!("GET {rest}"),
                            format!("{} user(s) returned without authentication, e.g. {} (masked).", users.len(), shown.join(", ")),
                            None,
                        ),
                        "Restrict the users endpoint to authenticated requests, e.g. \
                         `add_filter('rest_endpoints', function($e){ unset($e['/wp/v2/users'], $e['/wp/v2/users/(?P<id>[\\d]+)']); return $e; });` \
                         or block it at the WAF. Use a display name that differs from the login name.",
                    ));
                }
            }
            Ok(_) => {}
            Err(e) => ctx.warn(ID, format!("GET users endpoint failed: {e}")),
        }

        let author = ctx.url("/?author=1");
        match ctx.client.get(&author, ID).await {
            // The client follows in-scope redirects, so a leak shows up as the final path.
            Ok(r) => {
                if let Some(name) = author_from_path(r.url.path()) {
                    findings.push(Finding::new(
                        ID,
                        "WordPress author archive reveals a username",
                        Severity::Low,
                        Tier::Passive,
                        ctx.host_name(),
                        "/?author=1",
                        Evidence::new(
                            format!("GET {author}"),
                            format!("/?author=1 redirects to an author archive that exposes the login name ({}, masked).", mask(&name)),
                            None,
                        ),
                        "Disable author-ID redirects/archives (redirect `/?author=N` to the home page) and make sure the \
                         display name and author slug differ from the login name.",
                    ));
                }
            }
            Err(e) => ctx.warn(ID, format!("GET /?author=1 failed: {e}")),
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_users_from_rest_json() {
        let body = r#"[{"id":1,"name":"Ada","slug":"admin"},{"id":2,"name":"Bob","slug":"bob"}]"#;
        assert_eq!(parse_rest_users(body), vec!["admin".to_string(), "bob".to_string()]);
    }

    #[test]
    fn error_objects_and_garbage_yield_nothing() {
        assert!(parse_rest_users(r#"{"code":"rest_cannot_access","message":"no"}"#).is_empty());
        assert!(parse_rest_users("<html>").is_empty());
        assert!(parse_rest_users("[]").is_empty());
        assert!(parse_rest_users(r#"[{"name":"no id"}]"#).is_empty());
    }

    #[test]
    fn author_path_extraction() {
        assert_eq!(author_from_path("/author/admin/"), Some("admin".into()));
        assert_eq!(author_from_path("/author/admin"), Some("admin".into()));
        assert_eq!(author_from_path("/author/"), None);
        assert_eq!(author_from_path("/blog/"), None);
    }
}
