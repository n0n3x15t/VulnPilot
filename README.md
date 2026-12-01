# VulnPilot

A **defensive** external vulnerability scanner for web properties you are authorized to assess.
It detects common exposure classes, explains the fix, and (in later phases) scores, tracks and re-scans.
**Detect and advise only. It never exploits.**

> Status: **Phase 2** of 5 done. Scope, ownership proof and the `ScopedClient` choke point (Phase 0);
> nine passive checks, scoring with the KEV override and HTML/MD/JSON reports (Phase 1); SQLite history,
> scan-to-scan diffs, Slack alerts and a launchd schedule (Phase 2).
> Not built yet: OSV dependency audit and the CISA KEV tracker / `sync` / second launchd agent (Phase 3);
> active checks and Nuclei (Phase 4); the Tauri desktop app (Phase 5).

## Safety rules, enforced in code

| Rule | Where it is enforced |
|---|---|
| Only in-scope hosts | `ScopedClient::send` checks every request **and every redirect hop** against `scope.yaml` (host + effective port, no userinfo, no scheme downgrade). Off-scope redirects are not followed and are logged. |
| Non-destructive HTTP only | GET/HEAD/OPTIONS always; POST only with an `ActiveCap` (exists only under `--active`), a host with `active_ok: true`, and never to auth/admin paths; PUT/PATCH/DELETE never. |
| Rate-limited, polite | Global token bucket (default 5 req/s, evenly spaced), per-host concurrency cap, honest `User-Agent`, timeouts, 1 MiB response cap, stop flag (Ctrl-C). |
| Audit log | One line per request attempt (timestamp, method, host, path, check id, outcome), including blocked ones. Paths only, never query strings. |
| No secret leakage | `Evidence::new` redacts and truncates snippets; findings say `DB_PASSWORD present (len 16)`, never the value. |
| DNS stays in scope | Checks get a `ScopedDns` that only queries an in-scope host or a label under one (`_dmarc.<host>`), and audit-logs every lookup. |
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
cargo run -p vulnpilot-cli -- scan --all --report json,md,html
```

For a real host, copy `scope.example.yaml`, then:

```bash
cargo run -p vulnpilot-cli -- verify example.com   # prints the TXT record to publish
cargo run -p vulnpilot-cli -- scan --host example.com
```

Exit codes: `0` scanned everything, nothing Critical/High; `2` Critical/High found; `3` scan
incomplete (a host was skipped, unreachable or stopped, so "no findings" is not "clean"); `1` error.

Local files (set `VULNPILOT_HOME` to relocate them all): tokens in `~/.config/vulnpilot/tokens.json` (0600),
history in `~/.config/vulnpilot/vulnpilot.db`, optional `config.yaml` and `threat-data.json` in the same folder,
audit log in `~/Library/Logs/vulnpilot/audit.log`.

## Checks (all passive: read-only GETs and DNS lookups)

* `security-headers`: missing CSP, HSTS (HTTPS only), X-Content-Type-Options, X-Frame-Options / `frame-ancestors`, Referrer-Policy.
* `cors-wildcard-credentials`: reflected origin or `*` with `Access-Control-Allow-Credentials: true`.
* `exposed-files`: `.git/config`, `.env`, `wp-config.php.bak/.save`, `debug.log`, source maps found from script tags, `openapi.json`, `/api/health`, `/server-status`. A 200 alone is not enough; each path needs telltale content. Critical if it contains secret markers, else Medium.
* `cookie-flags`: missing `Secure` (HTTPS only) / `HttpOnly` / `SameSite`; a session cookie whose value looks static or guessable (readable, contains `admin`/`session`, low entropy, or a short number) is High. Cookie values are never shown.
* `software-fingerprint`: versions from `Server` / `X-Powered-By`, the `generator` meta tag, WordPress `/feed/` and `readme.html`, and plugin asset URLs, mapped to CVEs from the **local** data file. A component with no record is Info and the finding says that is not proof it is safe.
* `wp-user-enum`: `/?rest_route=/wp/v2/users` and `/?author=1`; usernames are masked in evidence.
* `email-dns`: weak or missing DMARC (`p=none`, no `rua`) and SPF (`+all`, `?all`, no `all`, duplicates). It does not chase `include:` targets, because those are other people's domains and outside scope, and a subdomain may inherit DMARC from its parent (the finding says so).
* `origin-exposure`: if a host is behind a CDN (judged from response headers), another **in-scope** host that serves the same site with no CDN headers is flagged as a reachable origin. Put suspected origin hostnames in `scope.yaml` to have them checked.
* `info-disclosure`: homepage and same-host JavaScript for cloud/provider keys, tenant IDs, OAuth redirect URIs and non-random `state`. Findings give the kind, file and length, never the value.

## Scoring

```
score = base[severity] x exposure x sensitivity x exploit
  base      Critical 10 · High 7.5 · Medium 5 · Low 2.5 · Info 1
  exposure  internet 1.0 · internal 0.5          (from scope.yaml)
  sensitivity high 1.2 · medium 1.0 · low 0.8    (from scope.yaml)
  exploit   KEV member 1.5, else 1 + EPSS, else 1.0
```

**KEV overrides everything:** a finding whose CVE is in the CISA KEV catalog ranks above every other
finding, whatever its score, and is labelled "fix ASAP: exploited in the wild".

KEV and EPSS come from a local file, `<config dir>/threat-data.json` (or `--threat-data`), which
`sync` will populate in Phase 3. Until then the file is optional: with no data, scoring uses severity,
exposure and sensitivity only, the report says so, and nothing can be flagged as KEV. Format:

```json
{ "kev":  { "CVE-2021-41773": { "due_date": "2021-12-01", "required_action": "Apply updates." } },
  "epss": { "CVE-2021-42013": 0.97 },
  "cves": [ { "id": "CVE-0000-0000", "product": "nginx", "introduced": "1.0.0", "fixed": "1.2.3",
              "severity": "high", "summary": "..." } ] }
```

A two-entry CVE seed (Apache 2.4.49/2.4.50) is bundled so `software-fingerprint` can be demonstrated and
regression-tested. It is **not** coverage: real coverage arrives via `sync` (Phase 3), OSV, and Nuclei (Phase 4).

## Reports

`--report json,md,html` writes `vulnpilot-scan-<time>.{json,md,html}`. The HTML report is a single printable
file (no scripts, no external resources): severity counts, a ranked index, then per-finding evidence and the
recommended fix. Scan output is untrusted (it mirrors what sites return), so HTML is auto-escaped and
Markdown is escaped by hand.

## History, diffs and alerts

Every scan is recorded in a SQLite database (`<config dir>/vulnpilot.db`, or `--db`), shared by scheduled
runs and the future desktop app. `scan` then compares the result with history and prints what changed:

```
since the previous scan: 2 new · 1 resolved · 0 escalated · 18 still open
  + new       [High] CORS allows any origin with credentials  /api
  - resolved  [Medium] Exposed debug/application log  /debug.log
```

* **new**: not seen before (a finding that was fixed and came back counts as new, with a fresh age).
* **resolved**: gone, and the check that produces it ran to completion this time.
* **escalated**: severity went up, or its CVE newly appeared in the KEV catalog.
* **still open**: keeps its original `first_seen` age, matched by `check + host + endpoint`.

"Could not look" is never "fixed": an unreachable host, a check that errored, a stopped scan, or an active
check skipped without `--active` resolves nothing (the output says how many earlier findings were not
re-checked). History is compared per host and per check, so ages survive those gaps.

```bash
vulnpilot-cli history [--host H]          # past scans, with new/resolved counts
vulnpilot-cli report <id|latest> --report html,md,json
```

**Alerts.** Only new or escalated findings alert (resolved and still-open never do). Set the webhook in
`<config dir>/config.yaml` (and `chmod 600` it), or export `VULNPILOT_SLACK_WEBHOOK`:

```yaml
slack_webhook: https://hooks.slack.com/services/T000/B000/XXXX
alert_min_severity: low        # info | low | medium | high | critical (KEV always alerts)
```

```bash
vulnpilot-cli alert test       # send a test message
vulnpilot-cli scan --all --no-alert   # record history but stay quiet
```

Alert text carries only title, severity, location and score: never evidence, snippets or secrets, and it is
escaped so scan output cannot ping `@channel` or inject links. The webhook URL is treated as a secret (never
logged or echoed in an error). The first scan of a host is labelled a baseline. Email is not built yet; the
message is destination-neutral so a `lettre` sink can be added later.

## Scheduling (launchd, no daemon)

```bash
cargo build --release
./target/release/vulnpilot-cli --scope /path/to/scope.yaml schedule install --interval-hours 24
```

This writes `~/Library/LaunchAgents/com.vulnpilot.scan.plist` (it does **not** load it). Then:

```bash
plutil -lint ~/Library/LaunchAgents/com.vulnpilot.scan.plist
launchctl load   ~/Library/LaunchAgents/com.vulnpilot.scan.plist
launchctl start  com.vulnpilot.scan      # run once now
launchctl unload ~/Library/LaunchAgents/com.vulnpilot.scan.plist
./target/release/vulnpilot-cli schedule uninstall
```

The job runs `scan --all --report html,json`, logs to `~/Library/Logs/vulnpilot/scan.{out,err}.log`, and writes
reports to `<config dir>/reports`. **launchd jobs do not inherit your shell environment**, so put the Slack webhook
in `config.yaml`, not only in an exported variable. The minimum interval is 1 hour. The second agent (KEV tracker)
arrives in Phase 3.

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
