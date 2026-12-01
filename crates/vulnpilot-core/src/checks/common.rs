//! Helpers shared by checks.

use crate::check::CheckContext;

/// A page that asks for a password. Found once per host and shared.
#[derive(Debug, Clone)]
pub struct LoginPage {
    pub path: String,
    pub url: url::Url,
    pub status: u16,
}

const LOGIN_PATHS: &[&str] = &[
    "/login", "/signin", "/sign-in", "/user/login", "/users/sign_in", "/account/login", "/accounts/login/", "/admin/login", "/wp-login.php", "/auth/login",
];

/// Does this HTML contain a password field?
pub fn has_password_field(html: &str) -> bool {
    let l = html.to_ascii_lowercase();
    l.contains("type=\"password\"") || l.contains("type='password'") || l.contains("type=password")
}

/// Look for a login page (read-only GETs, stops at the first hit). Cached in the context.
pub async fn discover_login(ctx: &CheckContext, check_id: &str) -> Option<LoginPage> {
    ctx.login
        .get_or_init(|| async {
            for path in LOGIN_PATHS {
                let url = ctx.url(path);
                match ctx.client.get(&url, check_id).await {
                    Ok(r) if r.status == 200 && has_password_field(&r.text()) => {
                        ctx.signal("login");
                        return Some(LoginPage { path: (*path).to_string(), url, status: r.status });
                    }
                    Ok(_) => {}
                    Err(e) => {
                        ctx.warn(check_id, format!("GET {path} failed: {e}"));
                        if ctx.client.is_stopped() {
                            return None;
                        }
                    }
                }
            }
            None
        })
        .await
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_field_detection() {
        assert!(has_password_field(r#"<input type="password" name="p">"#));
        assert!(has_password_field("<INPUT TYPE='PASSWORD'>"));
        assert!(has_password_field("<input type=password>"));
        assert!(!has_password_field(r#"<input type="text" name="password">"#), "a field NAMED password is not a password field");
        assert!(!has_password_field("<html>login</html>"));
    }
}
