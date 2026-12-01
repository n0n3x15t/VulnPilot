//! `surface-map` (passive): a handful of read-only GETs to learn what KIND of site this is (login, sign-up,
//! file upload, API, WordPress, checkout...). It reports no findings. What it learns feeds the per-host
//! manual-review checklist, which points at the flaws a scanner cannot find.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use async_trait::async_trait;
use regex::Regex;

use super::common::{discover_login, has_password_field};
use crate::check::{Check, CheckContext};
use crate::model::{Finding, Tier};

pub struct SurfaceMap;

pub const ID: &str = "surface-map";

static REGISTER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)href=["'][^"']*(register|signup|sign-up|create-account|join)\b"#).unwrap());
static CHECKOUT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)href=["'][^"']*(checkout|/cart|basket|payment|billing)"#).unwrap());
static RESET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)href=["'][^"']*(forgot|reset-password|lost-password|password-reset)"#).unwrap());
static ADMIN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)href=["'][^"']*(/admin|wp-admin|/dashboard|/manage)"#).unwrap());
static API: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)["'(][^"' )]*/(api|rest|graphql)(/|["' )])"#).unwrap());

/// What a page tells us about the site. Pure.
pub fn signals_from_html(html: &str) -> BTreeSet<&'static str> {
    let l = html.to_ascii_lowercase();
    let mut s = BTreeSet::new();
    if has_password_field(html) {
        s.insert("login");
    }
    if REGISTER.is_match(html) {
        s.insert("registration");
    }
    if l.contains("type=\"file\"") || l.contains("type='file'") || l.contains("type=file") || l.contains("multipart/form-data") {
        s.insert("upload");
    }
    if CHECKOUT.is_match(html) {
        s.insert("checkout");
    }
    if RESET.is_match(html) {
        s.insert("password-reset");
    }
    if ADMIN.is_match(html) {
        s.insert("admin");
    }
    if l.contains("wp-content") || l.contains("wp-includes") {
        s.insert("wordpress");
    }
    if API.is_match(html) {
        s.insert("api");
    }
    if l.contains("graphql") {
        s.insert("graphql");
    }
    s
}

#[async_trait]
impl Check for SurfaceMap {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Passive
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        match ctx.client.get(&ctx.url("/"), ID).await {
            Ok(r) => {
                for s in signals_from_html(&r.text()) {
                    ctx.signal(s);
                }
            }
            Err(e) => ctx.warn(ID, format!("GET / failed: {e}")),
        }
        // is there a login page at the usual addresses? (shared with the active checks, fetched once)
        let _ = discover_login(ctx, ID).await;
        // a read-only GraphQL probe: `{__typename}` asks nothing of the data
        if let Ok(r) = ctx.client.get(&ctx.url("/graphql?query=%7B__typename%7D"), ID).await {
            if r.status == 200 && r.text().contains("__typename") {
                ctx.signal("graphql");
            }
        }
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_kind_of_site_from_a_page() {
        let html = r#"<a href="/register">Join</a> <a href="/cart">Cart</a> <a href="/forgot-password">?</a> <a href="/wp-admin/">admin</a>
            <form method="post" enctype="multipart/form-data"><input type="file"></form>
            <link href="/wp-content/themes/x.css"><script src="/api/v1/config.js"></script>"#;
        let s = signals_from_html(html);
        for want in ["registration", "checkout", "password-reset", "admin", "upload", "wordpress", "api"] {
            assert!(s.contains(want), "missing {want}: {s:?}");
        }
        assert!(!s.contains("login"), "no password field on this page");
        assert!(signals_from_html(r#"<input type="password">"#).contains("login"));
    }

    #[test]
    fn a_plain_page_signals_nothing() {
        assert!(signals_from_html("<html><body><h1>Hello</h1><p>About our company</p></body></html>").is_empty());
    }
}
