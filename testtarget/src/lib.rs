//! A deliberately weak local web server used to validate VulnPilot end to end without touching any
//! real site. `Mode::Weak` exhibits the symptoms the checks look for; `Mode::Hardened` is the clean
//! control. Binds to loopback only.

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Router;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// The fake secret served at `/.env`. Tests assert that it never appears in any report.
pub const DB_PASSWORD: &str = "hunter2-S3cr3t!!";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Weak,
    Hardened,
}

pub struct TestServer {
    pub addr: SocketAddr,
    handle: JoinHandle<()>,
}

impl TestServer {
    pub fn host(&self) -> String {
        format!("127.0.0.1:{}", self.addr.port())
    }
    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.addr.port(), path)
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
    let app = Router::new().fallback(handle).with_state(mode);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    TestServer { addr, handle }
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

async fn handle(State(mode): State<Mode>, req: Request) -> Response {
    let path = req.uri().path().to_string();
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
            r
        }
        (Mode::Hardened, _) => not_found(),

        // ---- weak mode ----
        (Mode::Weak, "/") => {
            let mut r = resp(
                StatusCode::OK,
                "text/html",
                r#"<!doctype html><html><head><title>weak</title>
<script src="/static/app.js"></script>
<script src="https://cdn.other.invalid/lib.js"></script></head><body>welcome</body></html>"#,
            );
            // static, human-readable session cookie with no flags
            r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_static("session=admin_session; Path=/"));
            r.headers_mut().insert(header::SERVER, HeaderValue::from_static("Apache/2.4.49 (Unix)"));
            r
        }
        (Mode::Weak, "/static/app.js") => resp(StatusCode::OK, "application/javascript", "console.log('app');\n//# sourceMappingURL=app.js.map"),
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
        // verbose error on bad input (used by later checks)
        (Mode::Weak, "/search") if query.contains('\'') => resp(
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
