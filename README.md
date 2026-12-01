# VulnPilot

A **defensive** external vulnerability scanner for web properties you are authorized to assess.
It detects common exposure classes, explains the fix, and (in later phases) scores, tracks and re-scans.
**Detect and advise only. It never exploits.**

> Status: **Phase 0** of 5. Workspace, core model, scope + ownership proof, the `ScopedClient` choke
> point, three passive checks, JSON report, `scan`/`verify` CLI, and the `testtarget` server.
> Later phases (more checks, scoring, HTML/MD reports, SQLite history, alerts, launchd, OSV
> dependency audit, CISA KEV tracker, Nuclei, Tauri UI) are not built yet.

## Safety rules, enforced in code

| Rule | Where it is enforced |
|---|---|
| Only in-scope hosts | `ScopedClient::send` checks every request **and every redirect hop** against `scope.yaml` (host + effective port, no userinfo, no scheme downgrade). Off-scope redirects are not followed and are logged. |
| Non-destructive HTTP only | GET/HEAD/OPTIONS always; POST only with an `ActiveCap` (exists only under `--active`), a host with `active_ok: true`, and never to auth/admin paths; PUT/PATCH/DELETE never. |
| Rate-limited, polite | Global token bucket (default 5 req/s, evenly spaced), per-host concurrency cap, honest `User-Agent`, timeouts, 1 MiB response cap, stop flag (Ctrl-C). |
| Audit log | One line per request attempt (timestamp, method, host, path, check id, outcome), including blocked ones. Paths only, never query strings. |
| No secret leakage | `Evidence::new` redacts and truncates snippets; findings say `DB_PASSWORD present (len 16)`, never the value. |
| Ownership proof | With `require_ownership_proof: true` (the default), a host is skipped until DNS TXT `vulnpilot-verify.<host>` (or `_vulnpilot.<host>`) contains the local token. Lookup failures also fail closed. |

Checks only ever receive a `ScopedClient`; none build their own HTTP client.

## Build and run (macOS, Apple Silicon)

No Docker, no Homebrew libraries: `reqwest` uses `rustls`, and (in Phase 2) `rusqlite` compiles SQLite in.
The Phase 5 desktop app additionally needs the Xcode command-line tools (`xcode-select --install`).

Developed and tested with **Rust 1.97.0** (stable). A minimum supported version has not been verified.

```bash
cargo build --release
cargo test --workspace
```

Try it against the bundled weak target (touches nothing real):

```bash
cargo run -p testtarget -- --port 8088
```

```bash
cat > scope.yaml <<'EOF'
rate_limit_per_sec: 5
require_ownership_proof: false   # only for the local test target
hosts:
  - host: 127.0.0.1:8088
    scheme: http
EOF
cargo run -p vulnpilot-cli -- scan --all
```

For a real host, copy `scope.example.yaml`, then:

```bash
cargo run -p vulnpilot-cli -- verify example.com   # prints the TXT record to publish
cargo run -p vulnpilot-cli -- scan --host example.com
```

Exit codes: `0` scanned everything, nothing Critical/High; `2` Critical/High found; `3` scan
incomplete (a host was skipped, unreachable or stopped, so "no findings" is not "clean"); `1` error.

Local files: tokens in `~/.config/vulnpilot/tokens.json` (mode 0600), audit log in
`~/Library/Logs/vulnpilot/audit.log`. Set `VULNPILOT_HOME` to relocate both.

## Phase 0 checks

* `security-headers`: missing CSP, HSTS (HTTPS only), X-Content-Type-Options, X-Frame-Options / `frame-ancestors`, Referrer-Policy.
* `cors-wildcard-credentials`: reflected origin or `*` with `Access-Control-Allow-Credentials: true`.
* `exposed-files`: `.git/config`, `.env`, `wp-config.php.bak/.save`, `debug.log`, source maps found from script tags, `openapi.json`, `/api/health`, `/server-status`. A 200 alone is not enough; each path needs telltale content. Critical if it contains secret markers, else Medium.

## Honest limits

Automated scanning finds broad, known and pattern-detectable problems. It will **not** reliably find
business-logic flaws: privilege escalation by self-registration, mass assignment, broken object-level
access control. Those need manual testing. A per-host manual-review checklist will be emitted in Phase 4
so the tool points at those areas instead of pretending to cover them.

## Layout

```
crates/vulnpilot-core/   engine (no UI, no CLI parsing)
crates/vulnpilot-cli/    headless runner
testtarget/              deliberately weak axum server for tests (loopback only)
```
