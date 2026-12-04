# VulnPilot

A **defensive** external vulnerability scanner for web properties you are authorized to assess.
It detects common exposure classes, explains the fix, and (in later phases) scores, tracks and re-scans.
**Detect and advise only. It never exploits.**

> Status: **Phase 4** of 5 done (Phase 5, the desktop app, is described separately once built). Scope, ownership proof and the `ScopedClient` choke point (Phase 0);
> nine passive checks, scoring with the KEV override and HTML/MD/JSON reports (Phase 1); SQLite history,
> diffs, Slack alerts and a launchd schedule (Phase 2); dependency audit via OSV, the CISA KEV tracker,
> `sync`, and the second launchd agent (Phase 3); Nuclei for breadth, four active checks, and a per-host
> manual-review checklist (Phase 4). ZAP is deliberately not built (see below).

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

Exit codes: `0` scanned everything, nothing Critical/High; `2` Critical/High found **or anything exploited in the wild (KEV)**; `3` scan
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
./target/release/vulnpilot-cli kev sync      # once, by hand, so the first scheduled check has a catalog
./target/release/vulnpilot-cli --scope /path/to/scope.yaml schedule install --scan-interval-hours 24 --kev-interval-hours 12
```

This writes two agents under `~/Library/LaunchAgents/` (it does **not** load them):

* `com.vulnpilot.scan.plist` runs `vulnpilot-cli scan --all --report html,json`;
* `com.vulnpilot.kev.plist` runs `/bin/sh -c "vulnpilot-cli kev sync && vulnpilot-cli kev check"`, so a failed
  download never produces a stale "all clear".

```bash
plutil -lint ~/Library/LaunchAgents/com.vulnpilot.{scan,kev}.plist
launchctl load   ~/Library/LaunchAgents/com.vulnpilot.scan.plist
launchctl load   ~/Library/LaunchAgents/com.vulnpilot.kev.plist
launchctl start  com.vulnpilot.kev       # run once now
launchctl unload ~/Library/LaunchAgents/com.vulnpilot.scan.plist
launchctl unload ~/Library/LaunchAgents/com.vulnpilot.kev.plist
./target/release/vulnpilot-cli schedule uninstall
```

Logs go to `~/Library/Logs/vulnpilot/{scan,kev}.{out,err}.log`; scan reports to `<config dir>/reports`.
**launchd jobs do not inherit your shell environment**, so put the Slack webhook in `config.yaml`, not only in an
exported variable. The minimum interval is 1 hour. `audit` is **not** scheduled by these agents; run it by hand or add
your own agent.

## Breadth and depth (Phase 4)

### Nuclei (breadth)

Nuclei ships thousands of community templates (CVEs, exposed panels, misconfigurations) updated almost daily, which is how
the tool stays current without maintaining signatures. `scan` runs it automatically when it is installed
(`--no-nuclei` to skip); if it is not, the scan says so with a one-line install hint and carries on.

```bash
brew install nuclei              # or: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
vulnpilot-cli sync               # also runs `nuclei -update-templates`
vulnpilot-cli scan --all         # safe templates on every host
vulnpilot-cli scan --all --active   # + the active categories, on hosts with active_ok: true
```

**Nuclei is run THROUGH a scope proxy, so every one of its requests passes the same choke point as everything else.**
Nuclei makes its own HTTP requests and cannot be handed `ScopedClient`, so it is pointed at a loopback proxy
(`-proxy`, plus `-proxy-internal`) that forwards each request through `ScopedClient`:

* **scope, rate limit, per-host concurrency, stop flag and audit log** apply to Nuclei traffic (check id `nuclei` / `nuclei-active`);
* **GET/HEAD/OPTIONS only.** A POST is refused unless the scan is `--active`, the host has `active_ok: true`, and the path is not
  an auth/admin path (the safe tier is read-only even during an `--active` scan);
* **targets are generated from `scope.yaml`** as synthetic addresses (`127.77.0.N`), never a user string;
* a template with a **hard-coded external URL**, an **HTTPS tunnel (`CONNECT`)**, or a **redirect to an off-scope host** is
  blocked and logged, and nothing is sent to the external host (an off-scope `Location` is neutralised so a redirect-following
  template comes straight back through the proxy);
* only `http` templates run (`-type http`); OAST/interactsh, update checks and stdin are disabled;
* findings are mapped to the real host (never the synthetic address); a CVE in the template becomes the finding's CVE, so the
  KEV cross-match and scoring work on Nuclei results too, and extracted values are redacted.

These guarantees are tested against the **real Nuclei binary** with fixture templates written to try to escape (and the
tests were mutation-checked: breaking the proxy makes them fail). Run them with `VULNPILOT_NUCLEI=/path/to/nuclei cargo test`;
without Nuclei they skip.

**Never run, even with `--active`:** templates tagged `dos`, `intrusive`, `fuzz`, `bruteforce`, `default-login`, `oast`,
`ssrf`, `rce`, `sqli`, `deserialization`, `upload` or `exploit`. Your spec lets `--active` unlock "intrusive" templates, but
that conflicts with "never write, brute-force or log in", so they are left out. The safe tier runs `tech`, `exposure`,
`misconfig`, `config`, `panel`, `token`, `disclosure` and `cve`; the active tier adds `xss`, `lfi`, `ssti`, `redirect`, `crlf`.

Residual risk, stated plainly: Nuclei itself is not sandboxed. The proxy covers everything that goes through Nuclei's HTTP
client; non-http template types are excluded by `-type http` rather than contained. Expect a scan with Nuclei to be slow at
the default 5 req/s (thousands of templates); that is the polite rate doing its job.

### Active checks (`--active` AND `active_ok: true`)

| Check | What it does | What it never does |
|---|---|---|
| `api-auth-missing` | GETs common admin/API paths with no session; a 200 with a JSON list of records is High | reads values: only field names and a count are reported |
| `verbose-errors` | GETs malformed query values, and sends **one** deliberately malformed POST to a contact-style form; flags stack traces, DB errors, env dumps, secrets (redacted) | submits a valid message, or POSTs to an auth/admin path |
| `auth-rate-limit` | a 10-request burst of GETs at the login page; Medium if nothing pushes back | submits credentials; and it says its own limits (low confidence) |
| `default-cred-advisory` | recognises a login form or a well-known admin panel (Tomcat, Jenkins, Grafana, phpMyAdmin, ...) and advises checking defaults | **tries any login, ever** |

A skipped active check is never counted as completed, so a passive rescan does not mark an earlier active finding "fixed"
(it is reported as "not re-checked") and the next active scan does not call it new.

### Manual-review checklist

Automated scanning does not reliably find business-logic flaws: privilege escalation by self-registration, mass assignment,
broken object-level access control. Every host's report therefore ends with a checklist of where a human should look
(authentication/session handling, role handling, object ownership, multi-step flows), plus items tailored by what the scan
noticed (sign-up, login, API, GraphQL, upload, checkout, admin, WordPress). A passive `surface-map` check supplies those signals.

### ZAP: not built

You asked for optional ZAP support. I left it out on purpose: ZAP's active scanner works by sending attack payloads with
POST/PUT/DELETE, which this tool's method policy forbids, and I could not run ZAP here to verify a driver. What is already
here (the scope proxy) is what a ZAP integration would sit behind, so it can be added once there is a ZAP to test against.

## Dependency audit (`audit`)

Reads **your own** lockfiles and manifests (no target host, no scan traffic) and asks OSV which packages you
run are vulnerable, and the public registries which are merely outdated.

```bash
vulnpilot-cli audit --path ~/code/web --path ~/code/api --report html
vulnpilot-cli audit --offline          # cached answers only, sends nothing
vulnpilot-cli audit --refresh          # ignore cache age
vulnpilot-cli audit --no-outdated      # skip the registry lookups
```

* **Formats:** `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements*.txt`,
  `poetry.lock`, `Pipfile.lock`, `Cargo.lock`, `go.sum`, `Gemfile.lock`, `composer.lock`. Where a directory has only a
  manifest (`package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`, `Gemfile`, `composer.json`) the declared range is
  reduced to its lowest allowed version and the finding says so; commit a lockfile for exact answers. A root lockfile
  covers workspace members. Symlinks are never followed; `node_modules`, `.git`, `target`, `vendor` and virtualenvs are skipped.
* **Findings:** package, installed version, vulnerable range, the version to upgrade to, every advisory id
  (GHSA/CVE/RUSTSEC/GO/PYSEC), severity, and a concrete upgrade command. Twin records of the same advisory (a GHSA and a
  RUSTSEC) are merged. Severity is the advisory's own label, else computed from a CVSS v3.x vector; an advisory that states
  none (e.g. CVSS v4 only) is treated as **Medium and says so**. **If a linked CVE is in KEV the finding is Critical.**
* **Outdated:** Info, only for exact versions with no known vulnerability. Private packages (a registry 404) are skipped.
  Version comparison is numeric and approximate: a pre-release installed next to its own final release is not flagged.
* **Privacy:** OSV receives `{ecosystem, name, version}` and the registries receive package **names**. Never paths,
  project names, hostnames or findings. Turn the registry lookups off with `--no-outdated` or `audit_check_outdated: false`.
* **Cache and outages:** answers are cached (`osv_cache_ttl_hours`, default 24). If OSV is unreachable the cache is used
  (and its age reported); a package with no cache is reported as **not checked**, and an unchecked run, an unreadable path
  or an empty directory never marks anything as fixed (exit 3).

Configure default projects in `<config dir>/config.yaml`:

```yaml
audit_paths: [~/code/web, ~/code/api]
audit_check_outdated: true
osv_cache_ttl_hours: 24
```

Audits are recorded like scans (mode `audit`, one "host" per project, `deps:<project>`), so history, diffs, ages,
alerts and reports all work the same, and `history` / `report` include them.

## CISA KEV tracker (`kev`, `sync`)

```bash
vulnpilot-cli kev sync     # download the catalog; report what is new since last time
vulnpilot-cli kev check    # cross-match against what you run; exits 2 if anything matches
vulnpilot-cli kev list     # newest first, marking the ones that affect you
vulnpilot-cli sync         # KEV + EPSS scores + refresh cached OSV answers
```

* The first `kev sync` is an **initial import** (everything would otherwise be "new"). Later syncs report entries first seen
  that run, and send a **digest** to Slack even when nothing matches you (`kev_digest: false` in `config.yaml` turns it off).
  A broken or empty download is refused and changes nothing.
* **`kev check`** matches the *current* catalog against the latest audit of each project (every CVE alias of every
  vulnerable package) and the CVEs on each host's latest findings. A CVE added to KEV *after* your last scan still matches,
  with CISA's due date, required action, ransomware flag, EPSS and the version to upgrade to. A match alerts **once** (urgent,
  "FIX ASAP"); fixing it clears the record so a regression alerts again. If an audit or scan alert already announced it,
  `kev check` does not repeat it.
* **Host-side matching is only as broad as the CVE data the host checks have.** `software-fingerprint` maps components to
  CVEs from a tiny bundled seed (two Apache entries) plus any `cves` you add to `threat-data.json`, so it will rarely name
  a KEV CVE for a host. Package-side matching, via OSV, is broad. Nuclei (Phase 4) will widen the host side.
* EPSS is fetched only for CVEs you actually hold. NVD enrichment is not built (KEV and EPSS carry the ranking).
  `scan` and `audit` score with the KEV/EPSS data `sync` stored; `threat-data.json` still works for air-gapped use.

Feeds go through one allowlisted client (`FeedClient`), separate from the scan client: only `api.osv.dev`,
`www.cisa.gov`, `api.first.org` and the six package registries can be contacted, https only, POST only to OSV's
query endpoints, redirects re-validated, every request audit-logged. They are **not** scan targets and must not appear
in `scope.yaml`.

**TLS behind a corporate proxy:** feeds and scans trust the platform certificate store (macOS Keychain; `SSL_CERT_FILE`
on Linux) as well as the bundled roots, so a TLS-inspecting proxy whose CA is installed works.

## Recon tools (`recon`)

```bash
vulnpilot-cli recon app.example.com                          # every tool
vulnpilot-cli recon app.example.com --tools tls,headers,page --json
```

Read-only information gathering about one **in-scope** website, behind the same gates as a scan (scope file, ownership
proof, rate limit, stop flag, audit log, Tor mode). Thirteen tools:

| Tool | What it shows | Requests |
|---|---|---|
| `dns` | A/AAAA, CNAME, NS, MX, TXT, CAA, SOA; mail security: SPF, DMARC, MTA-STS, TLS-RPT, BIMI | DNS lookups for the site's own names only |
| `http` | redirect chain (an off-scope hop is shown, **not followed**), title, server, technology, CDN/WAF, cookie names and flags | the home page |
| `tls` | certificate subject, issuer, validity and days left, key and signature, whether it covers the host, every name on it | none extra (read from the same connection) |
| `headers` | security headers graded A to F with the reason for each (HSTS, CSP, framing, nosniff, referrer, permissions, COOP/CORP, version banners) | none extra |
| `page` | forms (login, file upload), scripts (third party, integrity hash), iframes, linked paths, other sites referenced | none extra |
| `files` | robots.txt, sitemap.xml, security.txt, humans.txt, openid-configuration | one GET each |
| `methods` | the `Allow` header; advertised PUT/DELETE are flagged, never tried | one OPTIONS |
| `email` | SPF DNS-lookup count (the 10 limit), DMARC policy strength and coverage, common DKIM selectors that resolve | DNS lookups only |
| `apispec` | exposed OpenAPI/Swagger documents and GraphQL endpoints (introspection flagged) | a short fixed list of GETs |
| `takeover` | a dangling CNAME pointing at an unclaimed provider resource (S3, GitHub Pages, Heroku, Azure, …) | DNS + the home page (reused) |
| `js` | old front-end libraries, secrets leaked in client-side scripts (redacted in evidence), API endpoints referenced | the in-scope scripts only |
| `cors` | origin validation: an arbitrary origin, `null`, look-alike domains (host as prefix or suffix) and the plain-`http` origin of an https site, each sent to `/` and `/api`; reads `Access-Control-Allow-*` only and flags what is accepted together with credentials | 5 GETs per path |
| `stack` | technologies in use (see [Stack](#technology-stack-stack)) | none: reuses the home response and the host's own DNS |
| `favicon` | the site's icon and its Shodan-style MurmurHash3, with a ready-to-paste `http.favicon.hash:` search for finding the same site or product elsewhere | the icon (a same-host one only; a CDN-hosted icon is never fetched) |

The `page` tool also runs a **third-party script watch**: it remembers the scripts each page loaded last time
(a small baseline in the config directory, keyed by host) and flags any that are **new** or that **lost** their
Subresource-Integrity hash since the last recon. A new third-party script on a page you did not change is the classic
sign of a supply-chain (Magecart) compromise. The first recon of a host just establishes the baseline.

`http`, `tls`, `headers`, `page`, `takeover` and `js` share **one** request for the home page. `email`, `apispec`,
`takeover` and `js` also raise **findings** (e.g. DMARC p=none, GraphQL introspection, a dangling CNAME, a leaked key).
Names found on a certificate, paths in robots.txt, links on the page and **third-party scripts are listed, never
fetched** (fetching an off-host script would leave scope). Cookie and secret values are never kept. Output from the
target has control characters stripped.

Left out of `recon` on purpose, because each would reach names or ports the scope file does not list, or an out-of-scope
service: subdomain brute-forcing, certificate-transparency and web-archive lookups, and domain-registration (RDAP)
expiry. The last two have their own opt-in commands (`intel`, `rdap`, below); subdomain discovery is `subfinder`.

## Technology stack (`stack`)

What a site runs, with the proof for each detection. **Passive and free:** it reads only the home response recon already
fetched (headers, cookie *names*, page body, script and stylesheet URLs) plus the host's own DNS (NS, MX, TXT, CNAME).
It sends no request of its own, never crawls, and never contacts a third party it finds, so it works over Tor.

```bash
vulnpilot-cli stack app.example.com          # detect one in-scope site
vulnpilot-cli stack --all                    # every site in the scope file
vulnpilot-cli stack --show --json            # last stored result, no network
vulnpilot-cli stack --all --sbom web.cdx.json   # + CycloneDX file of the detected web components
```

- **Proof per detection**: the exact header, cookie name, asset URL or snippet that matched, plus a confidence score;
  independent signals reinforce each other. A technology implied only by indirect signals (a session-cookie name, a
  server banner suffix) is marked **inferred**.
- **Versions meet risk**: each version is checked against an end-of-life table (an end-of-life version raises a
  `stack-eol` finding) and against the local CVE/KEV data. Absence of a CVE record never means "safe".
- **Changes**: each run is compared with the previous run of the same site: appeared, removed, version changed,
  **downgrade** (a stale deploy or rollback) and **hidden** (a banner that disappeared while the technology is still
  detected from other signals). Results live in `stack.json` in the config directory.
- **Custom rules**: `stack-rules.yaml` in the config directory uses the same format as the bundled
  `crates/vulnpilot-core/data/stack-rules.yaml` (`in: header|cookie|html|asset|dns-ns|dns-mx|dns-txt|dns-cname`, a regex
  whose first capture group is the version, optional `eol:`, `released:` and `latest:`; `eol` plus `released` draw the lifecycle timeline and version ladder). A rule with the same name replaces the bundled
  one; a broken rule is skipped with a note, never fatal.

The desktop app's **Stack** screen lists the technologies of one site, worst first (needs action, outdated, no known
issues). Selecting one opens its page: a support timeline (released, end of fixes, today), the version ladder with
yours marked, the proof, and its CVEs. There is also an all-sites matrix of technology by site, and the change log. The **site picker** at the top of Findings,
Stack, Recon and Tools is one shared scope: choose a site once and every one of those screens follows it.

## Web crawl and site packages (`crawl`)

Download an in-scope website and check the packages it ships.

```bash
vulnpilot-cli crawl app.example.com                      # crawl, mirror, then audit the packages against OSV
vulnpilot-cli crawl app.example.com --no-audit --max-pages 200 --depth 4
vulnpilot-cli crawl app.example.com --offline            # cached vulnerability data only
```

- **Stays on the host.** Only hosts in `scope.yaml` (with ownership proven) can be crawled, not "any website". Every
  request goes through the scoped client: rate-limited, audit-logged, stoppable. Links to other hosts, including CDNs,
  are listed and **never fetched**.
- **GET only, text only.** Pages, scripts, stylesheets, JSON and source maps are saved to a mirror folder
  (`<config dir>/crawl/<host>/site/`); images, fonts and media are not downloaded. Paths that look state-changing
  (`/logout`, `/delete/…`, `/reset`, …) are never requested. Limits: 60 files, depth 3, 40 MB by default.
- **Where packages come from**: library banners and conventional file names for well-known libraries (an unknown name is
  your own bundle and is not guessed at), CDN URLs read from the page (`…/npm/lodash@4.17.15/…`, cdnjs, unpkg), the
  `package.json` files embedded in published **source maps**, and a short fixed list of exposed manifests
  (`/package.json`, `/package-lock.json`, `/yarn.lock`, `/composer.json`, `/composer.lock`, `/requirements.txt`,
  `/Gemfile.lock`). Bundled packages with no discoverable version are listed but cannot be audited.
- **Audit.** The packages go through the same OSV audit as `audit`, saved as the project `<host> (web)`, so vulnerable
  versions appear on the Packages screen with their fixed versions. This sends package names and versions to OSV.
- **Findings from the crawl itself**: a public dependency manifest (Medium), published source maps (Low), and secrets in
  your scripts (High, redacted). These are shown in the crawl result, not stored in the findings list.

The desktop app has a **crawl site** row at the top of the Packages screen.

## External tools (`tools`)

Run established security tools (nmap, httpx, dalfox, sqlmap, …) as separate processes, under the same gates. This is
the one place VulnPilot sends **active** traffic, and only when you ask for it.

```bash
vulnpilot-cli tools list                                      # what is registered / installed
vulnpilot-cli tools run httpx app.example.com                 # a passive tool
vulnpilot-cli tools run nmap app.example.com --active         # an active tool (needs active_ok on the host)
```

The gates, enforced in code (and re-checked at the call site), in order:

1. **Ownership proven.** A tool only runs against a host whose DNS ownership was verified — type-enforced: the runner
   needs a token minted only from a passing ownership check (or when the scope turns the requirement off).
2. **In scope.** The target is built from the scope entry, never a free-form string, so a tool cannot be aimed elsewhere.
3. **Active opt-in.** Payload-sending tools need `--active` **and** the host's `active_ok: true`. Passive tools need neither.
4. **Tor off.** External binaries don't honour VulnPilot's Tor switch, so none run while Tor mode is on (revisited later).
5. **Installed.** Missing tools are listed with an install hint, never half-run.

Every run is rate-limited from `rate_limit_per_sec` (passed to each tool's own flag) and written to the audit log.

| Tool | Intensity | Notes |
|---|---|---|
| `subfinder` | passive | subdomain discovery from public sources |
| `dnsx` | passive | DNS records for the host |
| `httpx` | passive | HTTP probe: status, title, server, technologies |
| `tlsx` | passive | TLS certificate / configuration |
| `whatweb` | passive | technology fingerprint |
| `wafw00f` | passive | WAF / CDN detection |
| `katana` | passive | crawl (GET only), scoped to the host |
| `screenshot` | passive | headless Chromium/Chrome screenshot, **confined to the one host**: a fresh empty profile (no cookies or logins), `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE <host>"` so every other name fails to resolve, and a dead proxy for anything else, so third-party scripts, trackers and CDNs are never contacted. Saved under `~/.config/vulnpilot/screenshots/` |
| `naabu` | active | TCP connect port scan |
| `nmap` | active | TCP connect scan (`-sT`, no raw packets, top 200 ports, service detect); sensitive ports flagged |
| `ffuf` / `feroxbuster` | active | content discovery with a **bounded** wordlist |
| `dalfox` | active | reflected-XSS parameter analysis |
| `nikto` | active | web-server misconfiguration scan |
| `testssl` | active | `testssl.sh`: TLS protocols, ciphers and known attacks (Heartbleed, ROBOT, POODLE, …); many handshakes, so it needs `--active`. LOW and above become findings |
| `sqlmap` | active | SQL-injection **detection only**: `--level=1 --risk=1`, techniques `BEUT` (no stacked queries), **never** `--dump`, `--os-shell` or any data access |
| `nuclei` | — | runs inside the scan through the scope proxy (not spawned here) |

### Tools that read your own code (`tools local`)

`gitleaks`, `trivy` and `grype` scan a **folder on your computer**, not a host, so there is no target, scope entry or
ownership gate. They are still audit-logged, and the folder must exist.

```bash
vulnpilot-cli tools local gitleaks ~/code/shop         # committed secrets (always run with --redact: values never leave the tool)
vulnpilot-cli tools local trivy ~/code/shop            # vulnerable packages, risky config, secrets
vulnpilot-cli tools local grype ~/code/shop            # vulnerable packages
```

`gitleaks` is fully offline. `trivy` and `grype` download a vulnerability database, so, like every external tool, they
are refused while Tor mode is on. Secret values are never read from a report: findings carry the rule, file and line.

## SBOM export (`sbom`)

```bash
vulnpilot-cli sbom ~/code/shop                         # writes shop.cdx.json (CycloneDX 1.5)
vulnpilot-cli sbom ~/code/shop --out - --no-vulns      # to stdout, without audit results
```

Offline: reads the project's lockfiles (the same ones `audit` reads) and lists every pinned package as a component with a
package URL (purl). If the project has been audited, its vulnerabilities (advisory ids, severity, fixed version, and
whether it is known-exploited) are attached as CycloneDX `vulnerabilities`. In the app: **Packages → ⇩ sbom**.

## Public records (`intel`) — a second out-of-scope lookup

```bash
vulnpilot-cli intel app.example.com                           # crt.sh, Wayback Machine, Common Crawl
vulnpilot-cli intel app.example.com --sources ct --json
```

Certificate-transparency logs and web archives answer "what has the internet already recorded about my domain?":
forgotten subdomains (names in CT that are not in your scope file), staging/admin/VPN host names that are public, and
archived URLs that look sensitive (`.env`, `.sql`, `.git/`, tokens in query strings, which are scrubbed before display).
Like `rdap`, this contacts third-party archives, not your servers, so it is a documented exception to "only in-scope
hosts" with the same guard rails: **opt-in** (never part of a scan or a normal recon), **narrow** (only for a host already
in your scope file; CT is asked about its registrable domain, the archives about the host itself), **nothing it finds is
contacted**, **Tor-aware and fail-closed**, size-capped and audit-logged. In the app: **Recon → ⌕ public records**.

What is never built, whatever the mode: auto-exploitation to gain a shell or exfiltrate data. Detection, not takeover.

## Domain-registration expiry (`rdap`) — the one out-of-scope lookup

```bash
vulnpilot-cli rdap app.example.com                            # registration dates for the host's domain
```

Every other request in VulnPilot goes to a host in your scope file. **This one does not**: RDAP (the JSON successor
to WHOIS) answers from a public **registry** server, which is not your host and cannot be in scope. So it is the one
deliberate exception, and it is tightly fenced:

- **opt-in** — it only runs when you ask for it, never inside a scan or a normal recon;
- **tied to your scope** — it refuses unless the host is already in `scope.yaml`, and only fetches `…/domain/<your
  domain>`;
- **Tor-aware, fail-closed** — in Tor mode it goes through Tor, and if Tor is not connected it fails rather than
  revealing your IP;
- **audit-logged**, and marked in the log as an out-of-scope registry lookup.

It warns when the domain registration has expired or expires within 30 days. (Certificate expiry is covered in-scope by
the `tls`/`email` recon and a `tls-expiry` finding, with no extra request.)

## Local code checks (`code`)

An offline, read-only scan of a directory on disk — no network, no scope. Finds committed secrets (redacted in output)
and risky container / infrastructure configuration.

```bash
vulnpilot-cli code .                                          # scan the current directory
vulnpilot-cli code /path/to/repo --json
```

Checks: AWS/Google/Slack/Stripe/GitHub tokens, private-key blocks and generic `secret = "…"` assignments; Dockerfile
issues (unpinned base image, `ADD` from a URL, pipe-to-shell installs, privileged build steps); and IaC/compose issues
(`privileged: true`, services bound to `0.0.0.0`). Skips `.git`, `node_modules`, `target`, `vendor` and binaries; exits
non-zero when anything is found. Secret **values** are redacted in evidence.

## Tor mode

```bash
vulnpilot-cli --tor scan --all                      # built-in Tor (no install needed)
vulnpilot-cli --tor-socks 127.0.0.1:9050 recon app.example.com   # a Tor you already run (9150 = Tor Browser)
```

In the app press `o` (or click the `tor` badge). When Tor mode is on, **all** traffic goes through Tor and nothing is
ever sent directly: scan and recon requests, feed downloads (OSV, CISA KEV, EPSS, registries), alert webhooks and
Nuclei (which only talks to VulnPilot's scope proxy). DNS lookups (ownership proof, recon, email checks) are
sent as DNS-over-HTTPS *through Tor* instead of to your system resolver.

How it fails closed: there is one process-wide switch and every HTTP client is built through it. It adds a
`socks5h://` proxy (the `h` means Tor resolves the target name, so nothing is looked up locally) and ignores
`HTTP(S)_PROXY`. If Tor mode is on but Tor is not connected, building a client is an **error**: there is no direct
fallback. Tests prove this against a stand-in Tor: names (not IPs) reach the proxy, a dead proxy means the request fails
even when the target is directly reachable, and a blocked state refuses scan, feed, alert and DNS clients.

- **Built-in Tor** runs the Tor protocol in-process (arti, pure Rust) behind a loopback SOCKS5 server with a random
  password. First connect takes up to a minute; state is kept in `<config>/tor/`.
- **Your own Tor**: loopback addresses only.
- **Not reachable over Tor**: `localhost`, private ranges and `.local`/`.internal` names are skipped with a reason.
- `sync` does not update Nuclei templates in Tor mode (the nuclei downloader would connect directly).
- Tor hides your IP from the target; it is not magic: scope, ownership proof, rate limits and the audit log still apply,
  and many sites block or rate-limit Tor exit nodes. The audit log records requests as before.
- Tor's own connections to the Tor network (guards/relays) are, of course, direct: that is how Tor works. If Tor is
  blocked on your network, use bridges via your own Tor (`--tor-socks`).

## Traffic (read-only capture of your own browsing)

Watch your own browser traffic to your in-scope websites, including pages behind your login, and find issues in
real responses. It is a read-only local proxy: it **never edits, holds, rewrites or blocks** a request or response.

```bash
vulnpilot-cli traffic setup --trust     # create the private CA (and on macOS, trust it in your login keychain)
vulnpilot-cli traffic run --port 9091   # capture; Ctrl+C stops and saves issues to Findings
vulnpilot-cli traffic import browse.har # analyse a HAR saved from DevTools, offline (no proxy, no network)
vulnpilot-cli traffic remove            # untrust and delete the CA and all captures
```

Point a separate browser profile (or Firefox) at `127.0.0.1:9091` for HTTP and HTTPS. The proxy also serves its CA
at `http://<proxy>/vulnpilot-ca.pem`.

- **Only your scope is decrypted.** The CA is created on your machine and is *name-constrained* to the names in
  `scope.yaml`, so even if it leaked it could not be used for other sites. Leaf certificates are only minted for
  in-scope hosts; every other HTTPS connection is a blind tunnel (counted, never decrypted or recorded).
- **Listens on loopback only** and refuses non-loopback peers.
- **Secrets are redacted before anything is stored**: cookie values, `Authorization` credentials, secret-looking JSON
  keys and form fields. Captures go to `captures.db` and are deleted after the retention period (default 7 days);
  bodies over the size limit (default 1 MB) are not kept.
- **Passive analysis only**: verbose errors and stack traces, leaked secrets, insecure cookie flags, permissive CORS,
  missing security headers, mixed content, login forms over HTTP, cacheable authenticated responses, source maps
  and version banners. Issues are saved to Findings as a `traffic` run per website. A traffic finding is resolved only
  when the same page is seen again without the issue; a normal scan does not resolve it.
- **Replay is GET only**, through the same scoped, rate-limited, audit-logged client as scans. Requests the proxy
  relays are written to the audit log too.
- **Tor mode** applies: upstream connections go through Tor, and nothing is sent if Tor is not connected.
- Not supported: WebSockets to in-scope sites (refused with 501, so pause capture to use them), HTTP/2 to the
  browser (HTTP/1.1 is used), editing, breakpoints, and capturing other apps or the whole system.
- The CA private key is a `0600` file in `<config>/traffic/`, not in the Keychain. macOS trust is done with
  `security add-trusted-cert`; check your browser honours the name constraints before relying on it.
- If `NO_PROXY` includes `localhost`, tools like curl will bypass the proxy for local test sites.
- **HAR import/export.** `traffic import <file.har>` analyses a HAR you saved from your browser's DevTools entirely
  offline: out-of-scope requests are dropped, headers and bodies are redacted (a DevTools HAR is raw), then the same
  passive checks run. The app can also export its captures to HAR. This is CLI-only on purpose — the desktop app ships
  with no filesystem capability.

## Desktop app

A Tauri v2 app (Rust shell + Svelte/Vite/TypeScript front end) in the "Mission Control" design: a sidebar and
full-window panes, dense tables, and a detail panel on the right.

| Screen | Key | What you do there |
|---|---|---|
| Overview | 1 | exploited-vulnerability alert, totals, every website ranked by risk, fix-first list, trend |
| Targets | 2 | the scope: websites, ownership status and the DNS record to publish, add a site |
| Scan | 3 | pick websites and options; live counters, a checks-by-website grid, the request log as it happens |
| Findings | 4 | **one website at a time** (or all): filters, sorting, evidence, score breakdown, fix |
| Packages | 5 | lockfile audits per project; vulnerable and outdated packages with the version to upgrade to |
| KEV feed | 6 | CISA known-exploited vulnerabilities; the ones affecting you on top |
| History | 7 | every run, a per-severity chart, and what changed (new, fixed, worse, not re-checked) |
| Recon | 8 | the thirteen recon tools above plus public records, per website, with an Issues-found banner |
| Traffic | 9 | read-only capture of your own browsing of in-scope sites: live requests, issues, save to Findings |
| Tools | 0 | the external tools above (install state, intensity, live gating, run against the selected host) and the folder tools for your own code |

Keys: `1`-`9` and `0` screens · `/` search findings · `s` scan · `n` add a site · `t` theme · `o` Tor mode · `⌘K`/`Ctrl+K`
command palette (jump to any screen or website, or run an action).

Themes (press `t`, arrows preview live): Graphite (default), Midnight, Forest, Paper (light), plus Ayu, Tokyo Night, Catppuccin (Mocha/Latte), Gruvbox and Solarized, each in a dark and a light variant. The window frame follows the theme. New themes are a single entry in `crates/vulnpilot-ui/frontend/scripts/gen-themes.py` (about 14 core colours; the severity, alert and selection colours are derived), then `python3 scripts/gen-themes.py`.

- **No logic in the shell.** `crates/vulnpilot-core/src/ui_api.rs` holds every view model and query, with unit tests.
  The `#[tauri::command]` functions only marshal arguments. Scans, recon and audits run through the same pipeline as the CLI.
- **Scan output is untrusted** and rendered as escaped text only (no `{@html}`/`innerHTML`; a test enforces it).
- **Minimal capabilities**: `core:default` plus window drag/maximise/theme/background. No filesystem, shell, HTTP or opener plugin.

Develop in a browser with sample data (no Rust needed):

```bash
cd crates/vulnpilot-ui/frontend && npm install && npm run dev      # http://localhost:5173
npm run check && npm test                                          # svelte-check + vitest
npm run build && npx vite preview --port 4173 &                    # then, with Playwright installed:
node e2e/ui.e2e.cjs                                                # 21 browser checks
```

Run or build the real app on your Mac (needs Xcode Command Line Tools: `xcode-select --install`):

```bash
cd crates/vulnpilot-ui/frontend && npm install
npm run tauri -- dev                                               # run with hot reload
npm run tauri -- build                                             # produces .app and .dmg
```

The bundles land in `target/release/bundle/macos/VulnPilot.app` and `target/release/bundle/dmg/`. The app is unsigned:
open it with right-click > Open the first time.

## Honest limits

Automated scanning finds broad, known and pattern-detectable problems. It will **not** reliably find
business-logic flaws: privilege escalation by self-registration, mass assignment, broken object-level
access control. Those need manual testing. A per-host manual-review checklist will be emitted in Phase 4
so the tool points at those areas instead of pretending to cover them.

## Layout

```
crates/vulnpilot-core/   engine (no UI, no CLI parsing)
crates/vulnpilot-cli/    headless runner
crates/vulnpilot-ui/     Tauri desktop app: src-tauri (thin commands) + frontend (Svelte)
testtarget/              deliberately weak axum server for tests (loopback only)
```
