//! Hand-written checks. Each one is detect-and-advise: read-only requests, redacted evidence.

pub mod api_auth_missing;
pub mod auth_rate_limit;
pub mod common;
pub mod cookie_flags;
pub mod cors;
pub mod default_cred_advisory;
pub mod email_dns;
pub mod exposed_files;
pub mod info_disclosure;
pub mod origin_exposure;
pub mod security_headers;
pub mod software_fingerprint;
pub mod surface_map;
pub mod verbose_errors;
pub mod wp_user_enum;

use url::Url;

/// `path?query` of a URL, for the `endpoint` field.
pub(crate) fn endpoint_of(url: &Url) -> String {
    match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    }
}
