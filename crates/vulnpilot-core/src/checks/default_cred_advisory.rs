//! `default-cred-advisory` (active tier): detect a login form or a well-known admin panel and ADVISE checking
//! for default credentials. It never tries a login, ever: no default passwords, no guessing. The finding lists
//! the vendor's documented defaults so a human can verify they were changed.

use async_trait::async_trait;

use super::common::discover_login;
use super::endpoint_of;
use crate::check::{Check, CheckContext};
use crate::client::ScopedResponse;
use crate::model::{Evidence, Finding, Severity, Tier};

pub struct DefaultCredAdvisory;

pub const ID: &str = "default-cred-advisory";

pub struct Panel {
    pub name: &'static str,
    pub path: &'static str,
    /// Documented defaults, for a human to verify were changed. Never used by this tool.
    pub defaults: &'static str,
    detect: fn(&ScopedResponse) -> bool,
}

fn body_has(r: &ScopedResponse, needle: &str) -> bool {
    r.status < 500 && r.text().to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
}

pub const PANELS: &[Panel] = &[
    Panel { name: "Apache Tomcat Manager", path: "/manager/html", defaults: "tomcat/tomcat, admin/admin or admin with an empty password", detect: |r| (r.status == 401 || r.status == 200) && (r.header("www-authenticate").is_some_and(|h| h.to_ascii_lowercase().contains("tomcat")) || body_has(r, "tomcat web application manager")) },
    Panel { name: "Jenkins", path: "/login", defaults: "admin with the initial password from the install log, or no authentication at all if security was never enabled", detect: |r| r.header("x-jenkins").is_some() || body_has(r, "<title>sign in [jenkins]") },
    Panel { name: "Grafana", path: "/login", defaults: "admin/admin", detect: |r| body_has(r, "grafana") && body_has(r, "password") },
    Panel { name: "phpMyAdmin", path: "/phpmyadmin/", defaults: "root with an empty password", detect: |r| r.status == 200 && body_has(r, "phpmyadmin") },
    Panel { name: "RabbitMQ Management", path: "/", defaults: "guest/guest", detect: |r| body_has(r, "rabbitmq management") },
    Panel { name: "Zabbix", path: "/", defaults: "Admin/zabbix", detect: |r| body_has(r, "zabbix") && body_has(r, "password") },
    Panel { name: "SonarQube", path: "/sessions/new", defaults: "admin/admin", detect: |r| body_has(r, "sonarqube") },
    Panel { name: "Sonatype Nexus Repository", path: "/", defaults: "admin with the generated password (older versions: admin/admin123)", detect: |r| body_has(r, "nexus repository") },
];

#[async_trait]
impl Check for DefaultCredAdvisory {
    fn id(&self) -> &'static str {
        ID
    }
    fn tier(&self) -> Tier {
        Tier::Active
    }

    async fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut matched_any = false;
        let mut seen_paths: Vec<(&str, ScopedResponse)> = Vec::new();

        for p in PANELS {
            if ctx.client.is_stopped() {
                break;
            }
            let resp = match seen_paths.iter().position(|(path, _)| *path == p.path) {
                Some(i) => &seen_paths[i].1,
                None => match ctx.client.get(&ctx.url(p.path), ID).await {
                    Ok(r) => {
                        seen_paths.push((p.path, r));
                        &seen_paths.last().expect("just pushed").1
                    }
                    Err(e) => {
                        ctx.warn(ID, format!("GET {} failed: {e}", p.path));
                        continue;
                    }
                },
            };
            if !(p.detect)(resp) {
                continue;
            }
            matched_any = true;
            ctx.signal("admin");
            let url = ctx.url(p.path);
            findings.push(Finding::new(
                ID,
                format!("{} login is exposed: verify default credentials were changed", p.name),
                Severity::Medium,
                Tier::Active,
                ctx.host_name(),
                format!("{} [{}]", endpoint_of(&url), p.name),
                Evidence::new(
                    format!("GET {url}"),
                    format!(
                        "{} was identified at this address. This tool does NOT try any login. Documented defaults to verify were changed: {}.",
                        p.name, p.defaults
                    ),
                    None,
                ),
                format!(
                    "Confirm the {} default credentials no longer work (test with YOUR OWN account, not by guessing), set strong unique credentials and MFA, \
                     and take the interface off the public internet (VPN, IP allowlist or reverse-proxy authentication).",
                    p.name
                ),
            ));
        }

        if !matched_any {
            if let Some(login) = discover_login(ctx, ID).await {
                findings.push(Finding::new(
                    ID,
                    "Login form found: confirm no default credentials remain",
                    Severity::Info,
                    Tier::Active,
                    ctx.host_name(),
                    login.path.clone(),
                    Evidence::new(
                        format!("GET {}", login.url),
                        "A page with a password field was found. This tool does NOT attempt to log in, so it cannot tell whether any default or weak credential works.".to_string(),
                        None,
                    ),
                    "Check that no vendor-default, shared or test account exists (review user lists and installation docs), enforce a password policy and MFA, \
                     and make sure login attempts are rate-limited.",
                ));
            }
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_panel_lists_documented_defaults_and_a_probe_path() {
        for p in PANELS {
            assert!(!p.defaults.is_empty() && p.path.starts_with('/'), "{}", p.name);
        }
        let names: Vec<&str> = PANELS.iter().map(|p| p.name).collect();
        let mut dedup = names.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(names.len(), dedup.len());
    }

    fn resp(status: u16, headers: &[(&str, &str)], body: &str) -> ScopedResponse {
        let mut h = reqwest::header::HeaderMap::new();
        for (k, v) in headers {
            h.insert(reqwest::header::HeaderName::from_bytes(k.as_bytes()).unwrap(), reqwest::header::HeaderValue::from_str(v).unwrap());
        }
        ScopedResponse { url: url::Url::parse("http://h.test/").unwrap(), status, headers: h, body: body.as_bytes().to_vec(), truncated: false, peer_cert: None }
    }

    #[test]
    fn detectors_match_their_product_and_not_a_generic_page() {
        let by = |n: &str| PANELS.iter().find(|p| p.name.starts_with(n)).unwrap();
        assert!((by("Apache Tomcat").detect)(&resp(401, &[("www-authenticate", "Basic realm=\"Tomcat Manager Application\"")], "")));
        assert!((by("Jenkins").detect)(&resp(200, &[("x-jenkins", "2.400")], "")));
        assert!((by("Grafana").detect)(&resp(200, &[], "<title>Grafana</title><input type=password>")));
        assert!((by("phpMyAdmin").detect)(&resp(200, &[], "phpMyAdmin welcome")));
        for p in PANELS {
            assert!(!(p.detect)(&resp(200, &[], "<html><body>Welcome to my blog</body></html>")), "{} matched a generic page", p.name);
            assert!(!(p.detect)(&resp(404, &[], "not found")), "{} matched a 404", p.name);
        }
    }
}
