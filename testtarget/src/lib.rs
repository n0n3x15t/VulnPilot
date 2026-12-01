//! A deliberately weak local web server used to validate VulnPilot end to end without touching any
//! real site. `Mode::Weak` exhibits the symptoms the checks look for; `Mode::Hardened` is the clean
//! control. Binds to loopback only.

pub mod feeds;
pub use feeds::{kev_catalog, osv_vuln, spawn_feeds, FeedMock};

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Router;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// The fake secret served at `/.env`. Tests assert that it never appears in any report.
pub const DB_PASSWORD: &str = "hunter2-S3cr3t!!";

/// Fake live Stripe key served in `app.js`. Assembled at runtime so no secret-shaped literal sits in
/// the repository. Tests assert it never appears in any report.
pub fn fake_stripe_key() -> String {
    ["sk", "live", "TESTONLYabcdefghijkl0123"].join("_")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Weak,
    Hardened,
    /// Looks like a CDN edge in front of a shop (sends `cf-ray`).
    CdnFront,
    /// The shop's origin server, answering directly with no CDN headers.
    Origin,
    /// Serves a login page but answers 429 after a few requests (a site that DOES throttle).
    LoginThrottled,
}

/// State shared between the server task and the test that owns it.
pub struct Shared {
    mode: Mutex<Mode>,
    /// Path of every POST received (tests assert what was, and was not, ever POSTed).
    posts: Mutex<Vec<String>>,
    login_hits: AtomicUsize,
}

pub struct TestServer {
    pub addr: SocketAddr,
    shared: Arc<Shared>,
    handle: JoinHandle<()>,
}

impl TestServer {
    pub fn host(&self) -> String {
        format!("127.0.0.1:{}", self.addr.port())
    }
    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.addr.port(), path)
    }
    /// Flip the server's behavior between scans (e.g. "the team fixed the issues").
    pub fn set_mode(&self, mode: Mode) {
        *self.shared.mode.lock().unwrap() = mode;
    }
    /// Paths of every POST this server has received.
    pub fn posts(&self) -> Vec<String> {
        self.shared.posts.lock().unwrap().clone()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Start on an ephemeral loopback port.
pub async fn spawn(mode: Mode) -> TestServer {
    serve_on("127.0.0.1:0".parse().unwrap(), mode).await
}

pub async fn serve_on(addr: SocketAddr, mode: Mode) -> TestServer {
    assert!(addr.ip().is_loopback(), "testtarget only binds to loopback");
    let listener = TcpListener::bind(addr).await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let shared = Arc::new(Shared { mode: Mutex::new(mode), posts: Mutex::new(Vec::new()), login_hits: AtomicUsize::new(0) });
    let app = Router::new().fallback(handle).with_state(shared.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    TestServer { addr, shared, handle }
}

/// A tiny webhook receiver for alert tests: `POST /hook` records the body and returns 200,
/// `POST /fail` returns 500.
pub struct WebhookSink {
    pub addr: SocketAddr,
    pub received: Arc<Mutex<Vec<String>>>,
    handle: JoinHandle<()>,
}

impl WebhookSink {
    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.addr.port(), path)
    }
    pub fn bodies(&self) -> Vec<String> {
        self.received.lock().unwrap().clone()
    }
}

impl Drop for WebhookSink {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub async fn spawn_webhook() -> WebhookSink {
    use axum::routing::post;
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let store = received.clone();
    let app = Router::new()
        .route(
            "/hook",
            post(move |body: String| {
                let store = store.clone();
                async move {
                    store.lock().unwrap().push(body);
                    "ok"
                }
            }),
        )
        .route("/fail", post(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom") }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    WebhookSink { addr, received, handle }
}

fn resp(status: StatusCode, content_type: &str, body: impl Into<Body>) -> Response {
    let mut r = Response::new(body.into());
    *r.status_mut() = status;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap());
    r
}

fn not_found() -> Response {
    resp(StatusCode::NOT_FOUND, "text/plain", "Not found")
}

async fn handle(State(shared): State<Arc<Shared>>, req: Request) -> Response {
    let mode = *shared.mode.lock().unwrap();
    let path = req.uri().path().to_string();
    let is_post = req.method() == axum::http::Method::POST;
    if is_post {
        shared.posts.lock().unwrap().push(path.clone());
    }
    let query = req.uri().query().unwrap_or("").to_string();
    let origin = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()).map(str::to_string);

    let mut r = match (mode, path.as_str()) {
        (Mode::Hardened, "/") => {
            let mut r = resp(StatusCode::OK, "text/html", "<!doctype html><html><head><title>ok</title></head><body>hardened</body></html>");
            let h = r.headers_mut();
            h.insert("content-security-policy", HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'"));
            h.insert("strict-transport-security", HeaderValue::from_static("max-age=31536000"));
            h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
            h.insert("x-frame-options", HeaderValue::from_static("DENY"));
            h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
            h.insert(
                header::SET_COOKIE,
                HeaderValue::from_static("__Host-sid=9f86d081884c7d659a2feaa0c55ad015; Secure; HttpOnly; SameSite=Strict; Path=/"),
            );
            r
        }
        (Mode::Hardened, _) => not_found(),

        (Mode::LoginThrottled, "/login") => {
            let n = shared.login_hits.fetch_add(1, Ordering::SeqCst) + 1;
            if n > 3 {
                let mut r = resp(StatusCode::TOO_MANY_REQUESTS, "text/plain", "slow down");
                r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
                r
            } else {
                resp(StatusCode::OK, "text/html", "<html><body><form method=\"post\" action=\"/login\"><input name=u><input type=\"password\" name=p></form></body></html>")
            }
        }
        (Mode::LoginThrottled, _) => not_found(),

        (Mode::CdnFront, "/") | (Mode::Origin, "/") => {
            let mut r = resp(StatusCode::OK, "text/html", "<!doctype html><html><head><title>Acme Shop</title></head><body>shop</body></html>");
            if mode == Mode::CdnFront {
                r.headers_mut().insert("cf-ray", HeaderValue::from_static("8a1b2c3d4e5f6a7b-LHR"));
                r.headers_mut().insert(header::SERVER, HeaderValue::from_static("cloudflare"));
            } else {
                r.headers_mut().insert(header::SERVER, HeaderValue::from_static("nginx"));
            }
            r
        }
        (Mode::CdnFront, _) | (Mode::Origin, _) => not_found(),

        // ---- weak mode ----
        (Mode::Weak, "/") if query.contains("rest_route=/wp/v2/users") => resp(
            StatusCode::OK,
            "application/json",
            r#"[{"id":1,"name":"Ada","slug":"admin"},{"id":2,"name":"Bob","slug":"bobby"}]"#,
        ),
        (Mode::Weak, "/") if query.contains("author=1") => {
            let mut r = resp(StatusCode::MOVED_PERMANENTLY, "text/plain", "moved");
            r.headers_mut().insert(header::LOCATION, HeaderValue::from_static("/author/admin/"));
            r
        }
        (Mode::Weak, "/author/admin/") => resp(StatusCode::OK, "text/html", "<html><head><title>admin</title></head><body>posts</body></html>"),
        (Mode::Weak, "/feed/") => resp(
            StatusCode::OK,
            "application/rss+xml",
            "<?xml version=\"1.0\"?><rss><channel><generator>https://wordpress.org/?v=6.1.1</generator></channel></rss>",
        ),
        (Mode::Weak, "/") => {
            let mut r = resp(
                StatusCode::OK,
                "text/html",
                r#"<!doctype html><html><head><title>weak</title>
<meta name="generator" content="WordPress 6.1.1" />
<link rel="stylesheet" href="/wp-content/plugins/akismet/a.css?ver=4.0.1">
<script src="/static/app.js"></script>
<script src="https://cdn.other.invalid/lib.js"></script></head><body>welcome <a href="/login">Sign in</a>
<form method="post" action="/contact/send"><input name="msg"><input type="submit"></form></body></html>"#,
            );
            // static, human-readable session cookie with no flags
            r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_static("session=admin_session; Path=/"));
            r.headers_mut().insert(header::SERVER, HeaderValue::from_static("Apache/2.4.49 (Unix)"));
            r
        }
        (Mode::Weak, "/static/app.js") => resp(
            StatusCode::OK,
            "application/javascript",
            format!(
                "console.log('app');\nconst stripeKey = \"{}\";\nfetch(\"https://login.microsoftonline.com/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/oauth2/v2.0/authorize?client_id=x&redirect_uri=https%3A%2F%2Fapp.example.invalid%2Fcb&state=1234\");\n//# sourceMappingURL=app.js.map",
                fake_stripe_key()
            ),
        ),
        (Mode::Weak, "/static/app.js.map") => resp(
            StatusCode::OK,
            "application/json",
            r#"{"version":3,"sources":["src/app.ts"],"mappings":"AAAA","sourcesContent":["const k = 1;"]}"#,
        ),
        (Mode::Weak, "/.env") => resp(
            StatusCode::OK,
            "text/plain",
            format!("APP_NAME=demo\nDB_PASSWORD={DB_PASSWORD}\nAPP_ENV=production\n"),
        ),
        (Mode::Weak, "/debug.log") => resp(
            StatusCode::OK,
            "text/plain",
            "[01-Dec-2026 10:00:00 UTC] PHP Warning:  Undefined variable $x in /var/www/html/index.php on line 3\n",
        ),
        (Mode::Weak, "/api/health") => resp(StatusCode::OK, "application/json", r#"{"status":"ok","version":"1.2.3"}"#),
        (Mode::Weak, "/openapi.json") => resp(StatusCode::OK, "application/json", r#"{"openapi":"3.0.0","info":{"title":"demo"}}"#),
        (Mode::Weak, "/api/contacts") => resp(
            StatusCode::OK,
            "application/json",
            r#"[{"id":1,"name":"Ada","email":"ada@example.invalid"},{"id":2,"name":"Bob","email":"bob@example.invalid"}]"#,
        ),
        (Mode::Weak, "/login") => resp(
            StatusCode::OK,
            "text/html",
            "<html><head><title>Sign in</title></head><body><form method=\"post\" action=\"/login\"><input name=u><input type=\"password\" name=p></form></body></html>",
        ),
        // a Tomcat-style manager: answers 401 with the telltale realm (the scanner must never try to log in)
        (Mode::Weak, "/manager/html") => {
            let mut r = resp(StatusCode::UNAUTHORIZED, "text/html", "<html>401 Unauthorized</html>");
            r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"Tomcat Manager Application\""));
            r
        }
        // a contact form whose handler blows up on malformed input and leaks internals
        (Mode::Weak, "/contact/send") if is_post => resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain",
            "Traceback (most recent call last):\n  File \"/app/contact.py\", line 7, in send\nValueError: bad form data\nDATABASE_URL=postgres://app:s3cr3tpw@db/prod\nSECRET_KEY=abcdef0123456789abcdef",
        ),
        // verbose error on bad input (used by later checks)
        (Mode::Weak, "/search") if query.contains('\'') || query.contains("%27") => resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain",
            "Traceback (most recent call last):\n  File \"/app/db.py\", line 42, in query\npsycopg2.errors.SyntaxError: unterminated quoted string\nDATABASE_URL=postgres://app:***@db/prod",
        ),
        (Mode::Weak, "/search") => resp(StatusCode::OK, "text/plain", "no results"),
        // off-scope redirect, to prove redirects are re-checked against scope
        (Mode::Weak, "/redir-offscope") => {
            let mut r = resp(StatusCode::FOUND, "text/plain", "moved");
            r.headers_mut().insert(header::LOCATION, HeaderValue::from_static("http://evil.invalid/pwn"));
            r
        }
        (Mode::Weak, _) => not_found(),
    };

    // Weak CORS: reflect any Origin and allow credentials, on every path.
    if mode == Mode::Weak {
        if let Some(o) = origin.and_then(|o| HeaderValue::from_str(&o).ok()) {
            r.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
            r.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, HeaderValue::from_static("true"));
        }
    }
    r
}
