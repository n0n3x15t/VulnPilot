//! Hand-written checks. Each one is detect-and-advise: read-only requests, redacted evidence.

pub mod cors;
pub mod exposed_files;
pub mod security_headers;

use url::Url;

/// `path?query` of a URL, for the `endpoint` field.
pub(crate) fn endpoint_of(url: &Url) -> String {
    match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    }
}
