// Stand-in for the Rust commands when the page runs in a plain browser (`npm run dev`, screenshots, tests).
// Never used inside the real app. The data is invented and includes hostile-looking strings on purpose:
// the UI must show them as inert text.
import type {
  AddTargetResult, DiffView, FindingDetail, FindingRow, HistoryRow, KevFeed, Overview, OwnershipInfo, PackagesView,
  ReconReport, ReconTool, ScanDone, StackReport, StackTech, StackView, ScanEvent, ScanOptions, ScopeState, CrawlOutcome, TargetRow, TorStatus,
} from './types';

const iso = (daysAgo: number, h = 9, m = 12) => new Date(Date.UTC(2026, 11, 3, h, m) - daysAgo * 86400000).toISOString();

const f = (
  key: string, host: string, endpoint: string, check_id: string, title: string, severity: FindingRow['severity'],
  score: number, age: number, opts: { kev?: boolean; cve?: string; epss?: number; tier?: 'active' | 'passive' } = {},
): FindingRow => ({
  key, source: host.startsWith('deps:') ? 'dependency' : 'host', host, endpoint,
  location: host.startsWith('deps:') ? `${host.slice(5)} · ${endpoint}` : `${host}${endpoint}`,
  check_id, title, severity, score, kev: !!opts.kev, cve: opts.cve ?? null, epss: opts.epss ?? null,
  tier: opts.tier ?? 'passive', first_seen: iso(age), age_days: age,
});

export const FINDINGS: FindingRow[] = [
  f('k1', 'staging.example.com', '/', 'software-fingerprint', 'Apache httpd 2.4.49 path traversal', 'critical', 15, 12, { kev: true, cve: 'CVE-2021-41773', epss: 0.97 }),
  f('k2', 'deps:marketing-site', 'composer:facade/ignition@2.5.1', 'dependency-vuln', 'facade/ignition remote code execution', 'critical', 15, 30, { kev: true, cve: 'CVE-2021-3129', epss: 0.94 }),
  f('c1', 'example.com', '/.env', 'exposed-files', 'Exposed environment file containing secrets', 'critical', 12, 2),
  f('h1', 'app.example.com', '/api', 'cors', 'CORS reflects any origin with credentials', 'high', 8.4, 0),
  f('h2', 'app.example.com', '/api/contacts', 'api-auth-missing', 'Unauthenticated API returns records', 'high', 8.4, 0, { tier: 'active' }),
  f('h3', 'app.example.com', '/wp-json/', 'cors', 'CORS reflects any origin with credentials', 'high', 8.4, 9),
  f('l1', 'deps:marketing-site', 'npm:lodash@4.17.15', 'dependency-vuln', 'lodash prototype pollution', 'high', 7.5, 60, { cve: 'CVE-2020-8203', epss: 0.03 }),
  f('m1', 'example.com', '/', 'security-headers', 'Missing Content-Security-Policy', 'medium', 6, 44),
  f('m2', 'app.example.com', '/', 'cookie-flags', 'Session cookie without Secure/HttpOnly', 'medium', 6, 20),
  f('x1', 'blog.example.com', '/<img src=x onerror=alert(1)>', 'info-disclosure', '<script>alert("xss")</script> in error page', 'low', 2, 5),
  f('i1', 'example.com', '/', 'software-fingerprint', 'Server header discloses version', 'info', 1.2, 80),
  f('i2', 'app.example.com', '/', 'software-fingerprint', 'Server header discloses version', 'info', 1.2, 80),
];

const counts = { critical: 3, high: 4, medium: 2, low: 1, info: 2 };

export const OVERVIEW: Overview = {
  counts, total_open: FINDINGS.length, kev_open: 2,
  kev_matches: [
    { cve: 'CVE-2021-3129', kind: 'package', subject: 'facade/ignition 2.5.1', location: 'marketing-site/composer.lock', fixed_version: '2.5.2', due_date: '2026-12-05', required_action: 'Upgrade to a fixed version.', ransomware: true, epss: 0.94 },
    { cve: 'CVE-2021-41773', kind: 'host', subject: 'Apache httpd 2.4.49', location: 'staging.example.com', fixed_version: '2.4.51', due_date: '2026-12-12', required_action: 'Apply updates per vendor instructions.', ransomware: false, epss: 0.97 },
  ],
  kev_catalog_size: 1810,
  last_scan: { id: 42, started_at: iso(0), finished_at: iso(0, 9, 16), mode: 'passive', host_count: 4, new: 5, resolved: 3, escalated: 1, unreachable: 0 },
  top: FINDINGS.slice(0, 8), scanned_hosts: 4,
  trend: [9, 10, 9, 12, 11, 13, 12, 11, 9, 10, 8, 7, 7, 8, 7, 7].map((v, i) => ({ scan_id: 27 + i, started_at: iso(30 - i * 2), critical_high: v, total: v + 6 })),
};

const t = (host: string, over: Partial<TargetRow>): TargetRow => ({
  host, scheme: 'https', exposure: 'internet', data_sensitivity: 'medium', active_ok: false, last_scan_id: 42, last_scan_at: iso(0),
  reachable: true, open_critical: 0, open_high: 0, open_total: 0, ownership: 'token issued', ...over,
});

export const TARGETS: TargetRow[] = [
  t('example.com', { data_sensitivity: 'high', open_critical: 1, open_total: 3 }),
  t('app.example.com', { data_sensitivity: 'high', active_ok: true, open_high: 3, open_total: 5 }),
  t('staging.example.com', { active_ok: true, open_critical: 1, open_total: 1, ownership: 'no token yet' }),
  t('blog.example.com', { data_sensitivity: 'low', open_total: 1 }),
  t('wiki.internal.example.com', { exposure: 'internal', data_sensitivity: 'low', last_scan_id: null, last_scan_at: null, reachable: null, ownership: 'no token yet' }),
];

export const KEV: KevFeed = {
  total: 1810, synced: true, match_count: 2,
  entries: [
    ...OVERVIEW.kev_matches.map((m, i) => ({
      cve: m.cve, vendor: i ? 'Apache' : 'Laravel', product: i ? 'HTTP Server' : 'Ignition',
      name: i ? 'Apache HTTP Server path traversal' : 'Laravel Ignition remote code execution',
      description: 'A flaw an attacker can use without logging in.', date_added: '2021-11-03', due_date: m.due_date, ransomware: m.ransomware,
      required_action: m.required_action ?? '', affects_you: true, matches: [m],
    })),
    ...[
      ['CVE-2026-61500', 'Rejetto', 'HTTP File Server (HFS)', 'Rejetto HFS weak pseudo-random number generator', '2026-11-30', '2026-12-03'],
      ['CVE-2026-125160', 'TYPO3', 'TYPO3 CMS', 'TYPO3 CMS information disclosure', '2026-11-30', '2026-12-14'],
      ['CVE-2026-136716', 'Drupal', 'Drupal Core', 'Drupal Core improper check for unusual conditions', '2026-11-27', '2026-11-30'],
      ['CVE-2026-129243', 'OSGeo', 'GeoServer', 'OSGeo GeoServer incorrect authorization', '2026-11-27', '2026-11-30'],
      ['CVE-2026-133469', 'Vates', 'Xen Orchestra', 'Vates Xen Orchestra improper input validation', '2026-11-25', '2026-11-28'],
      ['CVE-2026-133323', 'Mitel', 'MiCollab', 'Mitel MiCollab OS command injection', '2026-11-25', '2026-11-28'],
    ].map(([cve, vendor, product, name, added, due], i) => ({ cve, vendor, product, name, description: 'Not something you run.', date_added: added, due_date: due, ransomware: i === 1, required_action: 'Apply mitigations per vendor instructions or discontinue use.', affects_you: false, matches: [] })),
  ],
};

export const PACKAGES: PackagesView = {
  last_audit_at: iso(1, 18, 0),
  projects: [
    {
      project: 'marketing-site', vulnerable: 2, outdated: 3, kev: 1,
      rows: [
        { project: 'marketing-site', ecosystem: 'Packagist', name: 'facade/ignition', installed: '2.5.1', exact: true, status: 'vulnerable', severity: 'critical', kev: true, advisories: ['CVE-2021-3129', 'GHSA-jj6p-r5m7-wf4f'], vulnerable_range: '< 2.5.2', upgrade_to: '2.5.2', source_file: 'composer.lock', age_days: 30 },
        { project: 'marketing-site', ecosystem: 'npm', name: 'lodash', installed: '4.17.15', exact: true, status: 'vulnerable', severity: 'high', kev: false, advisories: ['CVE-2020-8203'], vulnerable_range: '< 4.17.19', upgrade_to: '4.17.21', source_file: 'package-lock.json', age_days: 60 },
        { project: 'marketing-site', ecosystem: 'npm', name: 'left-pad', installed: '1.1.0', exact: true, status: 'outdated', severity: 'info', kev: false, advisories: [], vulnerable_range: null, upgrade_to: '1.3.0', source_file: 'package-lock.json', age_days: 200 },
        { project: 'marketing-site', ecosystem: 'PyPI', name: 'requests', installed: '2.25.0', exact: true, status: 'outdated', severity: 'info', kev: false, advisories: [], vulnerable_range: null, upgrade_to: '2.32.3', source_file: 'requirements.txt', age_days: 90 },
        { project: 'marketing-site', ecosystem: 'Packagist', name: 'laravel/framework', installed: '8.12.3', exact: true, status: 'outdated', severity: 'info', kev: false, advisories: [], vulnerable_range: null, upgrade_to: '11.9.2', source_file: 'composer.lock', age_days: 400 },
      ],
    },
    { project: 'vulnpilot', vulnerable: 0, outdated: 1, kev: 0, rows: [
      { project: 'vulnpilot', ecosystem: 'crates.io', name: 'chrono', installed: '0.4.45', exact: true, status: 'outdated', severity: 'info', kev: false, advisories: [], vulnerable_range: null, upgrade_to: '0.4.46', source_file: 'Cargo.lock', age_days: 10 },
    ] },
  ],
};

export const HISTORY: HistoryRow[] = [42, 41, 40, 39, 38, 37, 36, 35, 34, 33].map((id, i) => ({
  id, started_at: iso(i * 2), finished_at: iso(i * 2, 9, 16), mode: i === 2 || i === 8 ? 'audit' : i === 1 ? 'active' : 'passive', host_count: i === 2 || i === 8 ? 1 : 4,
  counts: { critical: 3 - (i % 2), high: 3 + (i % 3 === 0 ? 1 : 0), medium: 2, low: 1, info: 2 }, new: [5, 1, 0, 8, 1, 4, 2, 3, 1, 1][i], resolved: [3, 2, 0, 0, 4, 0, 1, 2, 0, 1][i],
  escalated: [1, 0, 0, 0, 0, 0, 0, 1, 0, 0][i], unreachable: 0, unverified: [2, 0, 0, 0, 3, 0, 0, 0, 0, 0][i],
}));

export const DIFF: DiffView = {
  scan_id: 42,
  hosts: [
    { host: 'app.example.com', assessed: true, first_scan: false, new: [FINDINGS[3], FINDINGS[4]], resolved: [{ ...FINDINGS[8], title: 'Session cookie without SameSite' }], escalated: [], still_open: 3, unverified: 0 },
    { host: 'example.com', assessed: true, first_scan: false, new: [], resolved: [{ ...FINDINGS[7], title: 'Missing X-Frame-Options' }], escalated: [{ row: FINDINGS[2], from: 'high', became_kev: false }], still_open: 2, unverified: 0 },
    { host: 'wiki.internal.example.com', assessed: false, first_scan: false, new: [], resolved: [], escalated: [], still_open: 0, unverified: 2 },
  ],
};

export const OWNERSHIP: OwnershipInfo = {
  hostname: 'staging.example.com', record_name: '_vulnpilot-verify.staging.example.com',
  alt_record_name: '_vulnpilot-verify.example.com', txt_value: 'vulnpilot-verify=7f3a9c1e5b2d4a60',
};

export const SCOPE: ScopeState = {
  path: '~/.config/vulnpilot/scope.yaml', error: null, searched: [], rate_limit_per_sec: 5, max_concurrency: 4,
  require_ownership_proof: true, host_count: TARGETS.length,
};

export function detail(key: string): FindingDetail | null {
  const row = FINDINGS.find((x) => x.key === key);
  if (!row) return null;
  const base = { critical: 10, high: 7.5, medium: 5, low: 2.5, info: 1 }[row.severity];
  const exploit = row.kev ? 1.5 : row.epss != null ? 1 + row.epss : 1;
  const env = row.check_id === 'exposed-files';
  return {
    row, request: `GET https://${row.host}${row.endpoint}`,
    note: env ? 'HTTP 200 and the content matches an environment file. Secrets detected: DB_PASSWORD present (len 14).' : 'Observed in a single read-only request.',
    snippet: env ? 'APP_NAME=demo\nAPP_ENV=production\nDB_HOST=10.0.4.12\nDB_PASSWORD=[redacted, len 14]' : row.title.includes('<script>') ? '<script>alert("xss")</script>' : null,
    remediation: env ? 'Move .env outside the web root and deny dotfiles at the web server. Rotate every secret it contained.' : 'Fix it at the source, then re-scan to confirm.',
    score_base: base, score_exploit: exploit, score_context: Math.round((row.score / (base * exploit)) * 100) / 100, report_scan_id: 42,
  };
}

/** Fake scan: emits the same events the Rust pipeline does. Returns a canceller. */
export function simulateScan(opts: ScanOptions, emit: (e: ScanEvent) => void, done: (d: ScanDone) => void): () => void {
  let stopped = false;
  const timers: number[] = [];
  const checks = ['security-headers', 'cors', 'exposed-files', 'cookie-flags', 'software-fingerprint', 'wp-user-enum', 'email-dns', 'origin-exposure', 'info-disclosure', 'surface-map'];
  const paths: Record<string, string[]> = { 'security-headers': ['/'], cors: ['/', '/api', '/api/v1/', '/wp-json/'], 'exposed-files': ['/.git/config', '/.env', '/debug.log', '/server-status'], 'cookie-flags': ['/'], 'software-fingerprint': ['/', '/feed/', '/readme.html'], 'wp-user-enum': ['/?rest_route=/wp/v2/users', '/?author=1'], 'email-dns': [], 'origin-exposure': [], 'info-disclosure': ['/vulnpilot-404-probe'], 'surface-map': ['/'] };
  const hosts = opts.hosts.filter((h) => !h.startsWith('wiki.'));
  let ms = 0;
  const at = (d: number, fn: () => void) => { ms += d; timers.push(window.setTimeout(() => !stopped && fn(), ms)); };
  at(80, () => emit({ type: 'started', hosts: opts.hosts, active: opts.active }));
  opts.hosts.filter((h) => h.startsWith('wiki.')).forEach((h) => at(40, () => emit({ type: 'skipped', host: h, reason: `${h} is a local/private address: Tor exit nodes cannot reach it` })));
  hosts.forEach((h, hi) => {
    at(120, () => emit({ type: 'host_started', host: h }));
    checks.forEach((c, ci) => {
      at(60, () => emit({ type: 'check_started', host: h, check: c }));
      (paths[c] ?? []).forEach((p) => at(45, () => emit({ type: 'request', method: c === 'cors' && p === '/api' ? 'OPTIONS' : 'GET', host: h, path: p, check: c, outcome: p.includes('.env') && hi === 0 ? '200' : p === '/server-status' ? '403' : p.includes('.git') || p.includes('debug') ? '404' : '200' })));
      if (c === 'cors' && hi === 1) at(30, () => emit({ type: 'request', method: 'GET', host: 'sso.vendor.test', path: '/login', check: c, outcome: 'BLOCKED:redirect-out-of-scope' }));
      at(50, () => emit({ type: 'check_finished', host: h, check: c, findings: (ci + hi) % 4 === 0 ? 1 : 0 }));
    });
    at(80, () => emit({ type: 'host_finished', host: h, reachable: true, findings: 3 }));
  });
  if (opts.nuclei) {
    at(120, () => emit({ type: 'nuclei_started', tier: 'safe', targets: hosts.length }));
    at(500, () => emit({ type: 'nuclei_finished', tier: 'safe', findings: 1, requests: 212, blocked: 0, completed: true }));
  }
  at(120, () => emit({ type: 'saved', scan_id: 43 }));
  at(60, () => {
    emit({ type: 'finished', findings: hosts.length * 3, critical: 1, high: 2, stopped: false });
    done({ ok: { scan_id: 43, counts: { critical: 1, high: 2, medium: 3, low: 1, info: 0 }, new: 2, resolved: 1, escalated: 0, incomplete: false, stopped: false, kev: 0, notes: [] } });
  });
  return () => {
    stopped = true;
    timers.forEach(clearTimeout);
    emit({ type: 'finished', findings: 0, critical: 0, high: 0, stopped: true });
    done({ ok: { scan_id: null, counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, new: 0, resolved: 0, escalated: 0, incomplete: true, stopped: true, kev: 0, notes: ['stopped by you'] } });
  };
}

export function mockRecon(host: string, tools: ReconTool[]): ReconReport {
  const all: ReconTool[] = ['dns', 'http', 'tls', 'headers', 'page', 'files', 'methods', 'email', 'apispec', 'takeover', 'js', 'cors', 'favicon', 'stack'];
  const use = tools.length ? tools : all;
  const want = (x: ReconTool) => use.includes(x);
  const findings: ReconReport['findings'] = [];
  if (want('email')) findings.push({ check_id: 'email-auth', title: 'DMARC policy is p=none', severity: 'low', host, endpoint: '/', remediation: 'Move to p=quarantine, then p=reject.', evidence: { request: `${host} DNS`, note: 'DMARC is monitor-only (p=none)', snippet: null } });
  if (want('apispec')) findings.push({ check_id: 'api-spec', title: 'GraphQL introspection enabled', severity: 'medium', host, endpoint: '/graphql', remediation: 'Disable introspection in production.', evidence: { request: 'GET /graphql', note: 'the GraphQL endpoint answers introspection queries, exposing the full schema', snippet: '{"data":{"__schema":{...}}}' } });
  if (want('js')) findings.push({ check_id: 'js-secret', title: 'Secret in JavaScript: Stripe live key', severity: 'high', host, endpoint: '/', remediation: 'Remove the secret from client-side code and rotate it.', evidence: { request: 'GET (in-scope script)', note: 'a Stripe live key appears in client-side JavaScript', snippet: 'sk_live_[redacted]' } });
  if (want('page')) findings.push({ check_id: 'script-watch', title: 'New third-party script appeared', severity: 'high', host, endpoint: '/', remediation: 'Confirm you added this script; pin it with Subresource Integrity and a strict CSP.', evidence: { request: `GET https://${host}`, note: 'a third-party script not seen on the last recon is now loaded: https://cdn.analytics.test/tag.js (no integrity hash)', snippet: 'https://cdn.analytics.test/tag.js' } });
  const corsRows: NonNullable<ReconReport['cors']>['rows'] = want('cors') ? ['/', '/api'].flatMap((path) => ([
    ['arbitrary', 'https://vulnpilot.probe', true], ['null', 'null', true], ['suffix', `https://${host}.vulnpilot.probe`, false], ['prefix', `https://vulnpilot-${host}`, false], ['http', `http://${host}`, false],
  ] as [string, string, boolean][]).map(([kind, origin, reflected]) => ({ path, kind, origin, acao: reflected ? origin : null, credentials: reflected, verdict: (reflected ? 'reflected' : 'not allowed') as 'reflected' | 'not allowed' }))) : [];
  if (corsRows.some((r) => r.kind === 'null' && r.verdict === 'reflected' && r.credentials)) findings.push({ check_id: 'cors-probe', title: 'CORS trusts the null origin with credentials', severity: 'high', host, endpoint: '/', remediation: 'Compare the Origin against an allowlist of exact, trusted origins. Never trust null.', evidence: { request: 'GET / (Origin: null)', note: 'Access-Control-Allow-Origin: null; credentials allowed: yes.', snippet: null } });
  return {
    host, tools: use, stopped: false, findings,
    stack: want('stack') ? mockStack().sites.find((x) => x.host === host) ?? mockStack().sites[0] : null,
    cors: want('cors') ? { rows: corsRows, errors: [] } : null,
    favicon: want('favicon') ? { url: `https://${host}/favicon.ico`, found: true, status: 200, bytes: 1150, content_type: 'image/x-icon', mmh3: -1840324437, sha256: '3f7a9c1e5b2d4a6089ab12cd34ef5678901a2b3c4d5e6f708192a3b4c5d6e7f8', shodan_query: 'http.favicon.hash:-1840324437', note: null } : null,
    script_changes: want('page') ? [{ kind: 'added', src: 'https://cdn.analytics.test/tag.js', third_party: true, integrity: false }, { kind: 'removed', src: 'https://old.cdn.test/legacy.js' }] : [],
    email: want('email') ? { spf: 'v=spf1 include:_spf.a.com include:_spf.b.com include:_spf.c.com a mx -all', spf_lookups: 5, spf_all: '-all (hard fail)', dmarc: 'v=DMARC1; p=none', dmarc_policy: 'none', dmarc_pct: 100, dkim_selectors: ['google', 'selector1'], notes: [] } : null,
    api_spec: want('apispec') ? [{ path: '/openapi.json', status: 200, kind: 'openapi/swagger document' }, { path: '/graphql', status: 200, kind: 'graphql (introspection enabled)' }] : [],
    takeover: want('takeover') ? { cname: [`${host}.s3.amazonaws.com`], provider: 'AWS S3', vulnerable: false, note: 'CNAME points at AWS S3 (claimed — serving content)' } : null,
    js: want('js') ? { scripts_analysed: 3, libraries: ['jQuery 3.4.1', 'Bootstrap 4.3.1'], endpoints: ['/api/v1/users', '/api/v1/orders', '/internal/debug'], secret_hits: ['Stripe live key'] } : null,
    dns: want('dns') ? {
      addresses: ['192.0.2.7', '2001:db8::7'], cname: [], ns: ['ns1.example-dns.net.', 'ns2.example-dns.net.'], mx: ['10 mail.example.com.'],
      txt: ['v=spf1 include:_spf.example.net -all', 'google-site-verification=abc'], caa: ['0 issue "letsencrypt.org"'], soa: ['ns1.example-dns.net. hostmaster.example.com. 2026113001 7200 3600 1209600 3600'],
      spf: 'v=spf1 include:_spf.example.net -all', dmarc: 'v=DMARC1; p=none; rua=mailto:dmarc@example.com', mta_sts: 'v=STSv1; id=20260101', tls_rpt: null, bimi: null, errors: [],
    } : null,
    http: want('http') ? {
      chain: [{ url: `http://${host}/`, status: 301, location: `https://${host}/`, note: null }, { url: `https://${host}/`, status: 200, location: null, note: null }],
      final_url: `https://${host}/`, status: 200, title: 'Example Domain <script>alert(1)</script>', server: 'nginx/1.18.0 (Ubuntu)', powered_by: 'PHP/7.4.3', content_type: 'text/html; charset=UTF-8',
      technologies: ['nginx 1.18.0 (Server header)', 'PHP 7.4.3 (X-Powered-By header)', 'WordPress 6.1.1 (generator meta tag)'], cookies: ['PHPSESSID', 'wp_lang'],
      security_headers: ['strict-transport-security', 'x-content-type-options'], edge: ['Cloudflare'],
      cookie_flags: [{ name: 'PHPSESSID', secure: true, http_only: false, same_site: null, persistent: false, domain: null }, { name: 'wp_lang', secure: false, http_only: false, same_site: 'Lax', persistent: true, domain: null }],
      errors: [],
    } : null,
    tls: want('tls') ? {
      subject: `CN=${host}`, issuer: 'C=US, O=Let\'s Encrypt, CN=R11', sans: [host, `www.${host}`, `mail.${host}`, `legacy-admin.${host}`], not_before: '2026-10-14', not_after: '2027-01-12',
      days_left: 40, self_signed: false, name_match: true, signature: 'SHA-256 with RSA', key: 'RSA 2048 bits', serial: '04:a1:9c:3e', warnings: [], errors: [],
    } : null,
    headers: want('headers') ? {
      grade: 'D', checks: [
        { name: 'strict-transport-security', status: 'good', value: 'max-age=31536000', note: 'long max-age' },
        { name: 'content-security-policy', status: 'missing', value: null, note: 'no limit on where scripts may load from' },
        { name: 'x-frame-options', status: 'missing', value: null, note: 'page can be framed (clickjacking)' },
        { name: 'x-content-type-options', status: 'good', value: 'nosniff', note: 'nosniff' },
        { name: 'referrer-policy', status: 'info', value: null, note: 'not set (browser default applies)' },
        { name: 'permissions-policy', status: 'info', value: null, note: 'not set' },
        { name: 'server', status: 'weak', value: 'nginx/1.18.0 (Ubuntu)', note: 'discloses a software version' },
        { name: 'x-powered-by', status: 'weak', value: 'PHP/7.4.3', note: 'discloses a software version' },
      ],
    } : null,
    page: want('page') ? {
      forms: [{ action: '/wp-login.php', method: 'POST', inputs: 4, password: true, file_upload: false }, { action: '/?s=', method: 'GET', inputs: 1, password: false, file_upload: false }],
      scripts: [{ src: '/wp-includes/js/jquery/jquery.min.js', third_party: false, integrity: false }, { src: 'https://cdn.analytics.test/tag.js', third_party: true, integrity: false }, { src: 'https://cdn.jsdelivr.test/npm/lib.js', third_party: true, integrity: true }],
      inline_scripts: 4, iframes: ['https://www.youtube.test/embed/abc'], internal_paths: ['/', '/about/', '/blog/', '/contact/', '/wp-login.php'], internal_links: 23,
      external_hosts: ['cdn.analytics.test', 'cdn.jsdelivr.test', 'twitter.test', 'www.youtube.test'], notes: ['1 third-party script(s) without an integrity hash: if that host is compromised, so is this page'],
    } : null,
    files: want('files') ? [
      { path: '/robots.txt', found: true, status: 200, summary: ['2 disallowed path(s)', 'disallow /admin', 'disallow /tmp', `sitemap https://${host}/sitemap.xml`] },
      { path: '/sitemap.xml', found: false, status: 404, summary: [] },
      { path: '/.well-known/security.txt', found: true, status: 200, summary: ['Contact: mailto:security@example.com', 'Expires: 2027-01-01T00:00:00Z'] },
      { path: '/humans.txt', found: false, status: 404, summary: [] },
      { path: '/.well-known/openid-configuration', found: false, status: 404, summary: [] },
    ] : [],
    methods: want('methods') ? { allow: ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT'], risky: ['PUT'], errors: [] } : null,
  };
}

/** Browser-only stand-in for adding a site: same input rules as the Rust side (the real check lives there). */
export function mockAddTarget(input: string, activeOk: boolean): AddTargetResult {
  const tx = input.trim();
  if (!tx) throw new Error('enter a website address, for example https://example.com');
  let u: URL;
  try { u = new URL(tx.includes('://') ? tx : `https://${tx}`); } catch { throw new Error('that does not look like a valid website address'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error(`only http and https sites can be tested (got ${u.protocol}//)`);
  if (u.username || u.password) throw new Error('remove the username/password from the address');
  if (!u.hostname.includes('.') && u.hostname !== 'localhost') throw new Error(`${u.hostname} is not a full host name (expected something like example.com)`);
  const host = u.host.toLowerCase();
  const added = !TARGETS.some((x) => x.host === host);
  if (added) TARGETS.push(t(host, { scheme: u.protocol === 'http:' ? 'http' : 'https', active_ok: activeOk, last_scan_id: null, last_scan_at: null, reachable: null, ownership: 'no token yet' }));
  return { host, scheme: u.protocol === 'http:' ? 'http' : 'https', added, scope_path: '(mock) scope.yaml', needs_ownership_proof: true };
}

// ---- Tor (browser stand-in: a fake connection that takes a few seconds) ----
let torStatus: TorStatus = { enabled: false, mode: 'embedded', state: 'off', progress: 0, message: 'Tor mode is off: traffic goes directly', socks: null };
let torTimer: number | undefined;
export const mockTorStatus = (): TorStatus => ({ ...torStatus });
export function mockTorSet(enabled: boolean, mode: 'embedded' | 'external', socks: string | null): TorStatus {
  clearInterval(torTimer);
  if (!enabled) { torStatus = { enabled: false, mode, state: 'off', progress: 0, message: 'Tor mode is off: traffic goes directly', socks: null }; return mockTorStatus(); }
  if (mode === 'external') {
    const addr = (socks ?? '127.0.0.1:9050').trim();
    const ok = /^(127\.0\.0\.1|\[::1\]):\d+$/.test(addr);
    torStatus = ok
      ? { enabled: true, mode, state: 'ready', progress: 1, message: `using your Tor at ${addr}. All traffic goes through it`, socks: `socks5h://${addr}` }
      : { enabled: true, mode, state: 'error', progress: 0, message: 'the external Tor SOCKS address must be on this machine (127.0.0.1 or ::1)', socks: null };
    return mockTorStatus();
  }
  torStatus = { enabled: true, mode, state: 'connecting', progress: 0.02, message: 'starting Tor ...', socks: null };
  torTimer = window.setInterval(() => {
    const p = Math.min(1, torStatus.progress + 0.12);
    torStatus = p >= 1
      ? { enabled: true, mode, state: 'ready', progress: 1, message: 'connected to the Tor network. All traffic goes through Tor', socks: 'socks5h://127.0.0.1:41873' }
      : { ...torStatus, progress: p, message: `connecting to the Tor network: ${Math.round(p * 100)}%` };
    if (p >= 1) clearInterval(torTimer);
  }, 400);
  return mockTorStatus();
}

// ---- Traffic (browser stand-in: a fake capture that records a scripted browsing session) ----
import type { TrafficEntry, TrafficEntrySummary, TrafficSettings, TrafficStatus, Sev } from './types';

const trafficState = {
  ca: false, trusted: false, running: false, settings: { port: 9091, retention_days: 7, keep_body_kb: 1024 } as TrafficSettings,
  entries: [] as TrafficEntry[], passed: 0, others: new Set<string>(), timer: 0 as number | undefined, step: 0,
};
const SCRIPT: Omit<TrafficEntry, 'id' | 'at'>[] = [
  { method: 'GET', scheme: 'https', host: 'app.example.com', port: 443, path: '/dashboard', status: 200, kind: 'html', duration_ms: 142, req_headers: [['host', 'app.example.com'], ['cookie', '_app_session=[redacted]'], ['user-agent', 'Mozilla/5.0']], req_body: null, resp_headers: [['content-type', 'text/html'], ['server', 'nginx/1.18.0'], ['cache-control', 'max-age=60']], resp_body: '<html><title>Dashboard</title>…</html>', resp_size: 38912, body_note: null,
    issues: [{ check: 'traffic-headers', severity: 'low', title: 'Pages are missing security headers', detail: 'content-security-policy (missing), x-frame-options (missing)', fix: 'Send these headers on every HTML response.', per_site: true }, { check: 'traffic-cache', severity: 'low', title: 'Logged-in responses can be stored by shared caches', detail: 'e.g. /dashboard has Cache-Control: max-age=60', fix: 'Send Cache-Control: no-store (or private).', per_site: true }] },
  { method: 'GET', scheme: 'https', host: 'app.example.com', port: 443, path: '/api/me', status: 200, kind: 'json', duration_ms: 64, req_headers: [['authorization', 'Bearer [redacted]']], req_body: null, resp_headers: [['content-type', 'application/json']], resp_body: '{"id":17,"email":"ada@example.com","role":"admin"}', resp_size: 1200, body_note: null,
    issues: [{ check: 'traffic-nosniff', severity: 'low', title: 'API responses without X-Content-Type-Options: nosniff', detail: 'e.g. /api/me', fix: 'Send X-Content-Type-Options: nosniff on every response.', per_site: true }] },
  { method: 'GET', scheme: 'https', host: 'app.example.com', port: 443, path: '/api/reports/export?format=csv', status: 500, kind: 'json', duration_ms: 880, req_headers: [['cookie', '_app_session=[redacted]']], req_body: null, resp_headers: [['content-type', 'application/json'], ['x-runtime', '0.871204']],
    resp_body: '{\n  "error": "Internal Server Error",\n  "exception": "PG::ConnectionBad",\n  "database_url": "postgres://app:[redacted]@10.0.4.12/prod",\n  "trace": ["app/services/report_export.rb:41:in `fetch_rows\'"],\n  "aws_secret_access_key": "[redacted]"\n}', resp_size: 3100, body_note: null,
    issues: [{ check: 'traffic-errors', severity: 'high', title: 'Error details in a response', detail: 'HTTP 500: Database error text, Ruby stack trace.', fix: 'Return a generic error to clients and log the details on the server only.', per_site: false }, { check: 'traffic-secrets', severity: 'critical', title: 'Secrets in a response', detail: 'credentials embedded in a connection URL present (values not stored).', fix: 'Remove them from the response and rotate every exposed credential.', per_site: false }] },
  { method: 'POST', scheme: 'https', host: 'app.example.com', port: 443, path: '/api/events', status: 201, kind: 'json', duration_ms: 41, req_headers: [['content-type', 'application/json']], req_body: '{"event":"view","page":"/dashboard"}', resp_headers: [['content-type', 'application/json']], resp_body: '{"ok":true}', resp_size: 86, body_note: null, issues: [] },
  { method: 'GET', scheme: 'https', host: 'app.example.com', port: 443, path: '/static/app.4f1c.js.map', status: 200, kind: 'json', duration_ms: 96, req_headers: [], req_body: null, resp_headers: [['content-type', 'application/json']], resp_body: null, resp_size: 1900000, body_note: 'body not kept: larger than 1024 KB',
    issues: [{ check: 'traffic-sourcemap', severity: 'low', title: 'Source map served', detail: 'Original source code can be rebuilt from it.', fix: 'Do not deploy .map files.', per_site: false }] },
  { method: 'PUT', scheme: 'https', host: 'app.example.com', port: 443, path: '/api/projects/17', status: 200, kind: 'json', duration_ms: 120, req_headers: [['content-type', 'application/json']], req_body: '{"name":"Q4 launch","password":"[redacted]"}', resp_headers: [['content-type', 'application/json']], resp_body: '{"id":17}', resp_size: 640, body_note: null, issues: [] },
  { method: 'GET', scheme: 'https', host: 'example.com', port: 443, path: '/account', status: 200, kind: 'html', duration_ms: 170, req_headers: [['cookie', 'sid=[redacted]']], req_body: null, resp_headers: [['content-type', 'text/html'], ['set-cookie', 'sid=[redacted]; Path=/']], resp_body: '<html><form method="post" action="/account/settings">…</form><script>alert("not executed")</script></html>', resp_size: 22000, body_note: null,
    issues: [{ check: 'traffic-cookies', severity: 'medium', title: "Cookie 'sid' without Secure, HttpOnly, SameSite", detail: 'Set by GET /account.', fix: 'Set Secure, HttpOnly and SameSite=Lax or Strict.', per_site: true }] },
  { method: 'GET', scheme: 'https', host: 'app.example.com', port: 443, path: '/api/debug/config', status: 200, kind: 'json', duration_ms: 58, req_headers: [], req_body: null, resp_headers: [['content-type', 'application/json']], resp_body: '{"env":"production","SECRET_KEY":"[redacted, len 40]"}', resp_size: 4000, body_note: null,
    issues: [{ check: 'traffic-secrets', severity: 'critical', title: 'Secrets in a response', detail: 'SECRET_KEY present (len 40) (values not stored).', fix: 'Remove them from the response and rotate every exposed credential.', per_site: false }] },
];
const sevOrder: Sev[] = ['critical', 'high', 'medium', 'low', 'info'];
const summ = (e: TrafficEntry): TrafficEntrySummary => ({ id: e.id, at: e.at, method: e.method, status: e.status, host: e.host, site: e.port === 443 || e.port === 80 ? e.host : `${e.host}:${e.port}`, path: e.path, kind: e.kind, size: e.resp_size, duration_ms: e.duration_ms, worst: sevOrder.find((s) => e.issues.some((i) => i.severity === s)) ?? null, issues: e.issues.length });
const tStatus = (): TrafficStatus => ({
  running: trafficState.running, address: trafficState.running ? `127.0.0.1:${trafficState.settings.port}` : null,
  ca: { exists: trafficState.ca, common_name: trafficState.ca ? 'VulnPilot Local CA 7f3a9c1e' : null, fingerprint: trafficState.ca ? '3F:9C:2E:1A:77:B0:4C:1E:9F:2A:1D:5E:8A:6B:4C:00' : null, created: trafficState.ca ? iso(0) : null, names: trafficState.ca ? TARGETS.map((t) => t.host) : [], missing_names: [], trusted: trafficState.ca ? trafficState.trusted : null, path: '~/.config/vulnpilot/traffic/vulnpilot-ca.pem' },
  counters: { recorded: trafficState.entries.length, passed_through: trafficState.passed, other_sites: trafficState.others.size, not_covered: [], errors: 0, issues: trafficState.entries.reduce((a, e) => a + e.issues.length, 0) },
  settings: { ...trafficState.settings }, platform_can_trust: true,
});
export const traffic = {
  status: tStatus,
  createCa: () => { trafficState.ca = true; trafficState.trusted = false; return tStatus(); },
  trust: () => { if (!trafficState.ca) throw new Error('create the certificate first'); trafficState.trusted = true; return tStatus(); },
  removeAll: () => { traffic.stop(); trafficState.ca = false; trafficState.trusted = false; trafficState.entries = []; trafficState.passed = 0; trafficState.others.clear(); return tStatus(); },
  start: () => {
    if (!trafficState.ca) throw new Error('create and trust the VulnPilot certificate first (Setup)');
    trafficState.running = true;
    trafficState.timer = window.setInterval(() => {
      const base = SCRIPT[trafficState.step % SCRIPT.length];
      trafficState.step += 1;
      trafficState.entries.push({ ...base, id: trafficState.entries.length + 1, at: new Date().toISOString() });
      trafficState.passed += 3; trafficState.others.add(['fonts.gstatic.test', 'www.google-analytics.test', 'cdn.jsdelivr.test'][trafficState.step % 3]);
    }, 350);
    return `127.0.0.1:${trafficState.settings.port}`;
  },
  stop: () => { clearInterval(trafficState.timer); const was = trafficState.running; trafficState.running = false; return was && trafficState.entries.length ? { scan_id: 44, sites: 2, new: 6, resolved: 0, open: 7 } : null; },
  save: () => (trafficState.entries.length ? { scan_id: 44, sites: 2, new: 6, resolved: 0, open: 7 } : null),
  list: (after: number) => trafficState.entries.filter((e) => e.id > after).map(summ),
  entry: (id: number) => trafficState.entries.find((e) => e.id === id) ?? null,
  replay: (id: number): [number, number] => { const e = trafficState.entries.find((x) => x.id === id); if (!e) throw new Error('no such request'); if (e.method !== 'GET') throw new Error(`only GET requests can be replayed; ${e.method} requests are view-only`); return [e.status, e.resp_size]; },
  clear: () => { trafficState.entries = []; },
  setSettings: (s: TrafficSettings) => { if (s.port < 1024) throw new Error('pick a port from 1024 up'); trafficState.settings = { ...s }; return { ...s }; },
};

// External security tools (nmap, httpx, dalfox, sqlmap, …)
import type { ToolInfo, ToolOutcome } from './types';

const TOOL_MOCK: ToolInfo[] = [
  { id: 'subfinder', summary: 'passive subdomain discovery from public sources', intensity: 'passive', installed: true, via_scan: false },
  { id: 'dnsx', summary: 'DNS records (A/AAAA/CNAME/NS/MX/TXT) for the host', intensity: 'passive', installed: true, via_scan: false },
  { id: 'httpx', summary: 'HTTP probe: status, title, server, detected technologies', intensity: 'passive', installed: true, via_scan: false },
  { id: 'tlsx', summary: 'TLS certificate and configuration details', intensity: 'passive', installed: true, via_scan: false },
  { id: 'whatweb', summary: 'web technology fingerprint', intensity: 'passive', installed: false, via_scan: false },
  { id: 'wafw00f', summary: 'detect a WAF / CDN in front of the site', intensity: 'passive', installed: false, via_scan: false },
  { id: 'katana', summary: 'crawl the site (GET only) and list reachable URLs', intensity: 'passive', installed: true, via_scan: false },
  { id: 'screenshot', summary: 'headless-browser screenshot; only this host can be reached (all other names fail to resolve)', intensity: 'passive', installed: true, via_scan: false },
  { id: 'naabu', summary: 'fast TCP connect port scan (top ports)', intensity: 'active', installed: true, via_scan: false },
  { id: 'nmap', summary: 'TCP connect port scan with service/version detection', intensity: 'active', installed: true, via_scan: false },
  { id: 'ffuf', summary: 'content discovery with a bounded wordlist', intensity: 'active', installed: true, via_scan: false },
  { id: 'feroxbuster', summary: 'recursive content discovery with a bounded wordlist', intensity: 'active', installed: true, via_scan: false },
  { id: 'dalfox', summary: 'reflected-XSS parameter analysis', intensity: 'active', installed: true, via_scan: false },
  { id: 'nikto', summary: 'web server misconfiguration and known-issue scan', intensity: 'active', installed: true, via_scan: false },
  { id: 'testssl', summary: 'TLS protocols, ciphers and known attacks (Heartbleed, ROBOT, POODLE, …); sends many handshakes', intensity: 'active', installed: true, via_scan: false },
  { id: 'sqlmap', summary: 'SQL-injection DETECTION only (level 1, risk 1, no data access)', intensity: 'active', installed: false, via_scan: false },
  { id: 'nuclei', summary: 'template scanner — runs inside the scan, through the scope proxy', intensity: 'active', installed: true, via_scan: true },
];

export const toolsList = (): ToolInfo[] => TOOL_MOCK.map((t) => ({ ...t }));

export function toolsRun(host: string, tool: string, active: boolean): ToolOutcome {
  const t = TOOL_MOCK.find((x) => x.id === tool);
  if (!t) throw new Error(`no such tool: ${tool}`);
  if (t.via_scan) throw new Error(`${tool} runs inside the scan through the scope proxy`);
  if (!t.installed) throw new Error(`${tool} is not installed.`);
  if (t.intensity === 'active' && !active) throw new Error(`this tool sends active payloads: run with --active and set active_ok: true for ${host}`);
  const F = (sev: Sev, title: string, endpoint: string, note: string): ToolOutcome['findings'][number] => ({ check_id: tool, title, severity: sev, host, endpoint, remediation: 'Review and remediate.', evidence: { request: `${host} via ${tool}`, note, snippet: null } });
  type Raw = Omit<ToolOutcome, 'artifacts'> & { artifacts?: string[] };
  const out: Record<string, () => Raw> = {
    nmap: () => ({ command: `nmap -sT -Pn -sV --top-ports 200 --max-rate 5 -oG - ${host}`, duration_ms: 8240, exit_ok: true, timed_out: false, note: null, findings: [F('medium', 'Sensitive service exposed on port 3306', 'tcp/3306', 'mysql 8.0 open on 3306/tcp')], facts: ['open tcp/80 http nginx 1.25', 'open tcp/443 https', 'open tcp/3306 mysql 8.0'] }),
    httpx: () => ({ command: `httpx -json -u https://${host}`, duration_ms: 420, exit_ok: true, timed_out: false, note: null, findings: [], facts: [`200 https://${host} Example · nginx · WordPress, PHP`] }),
    dalfox: () => ({ command: `dalfox url https://${host} --format json`, duration_ms: 15600, exit_ok: true, timed_out: false, note: null, findings: [F('high', 'Reflected XSS', '?q', "reflected XSS in parameter 'q' (CWE-79)")], facts: [] }),
    sqlmap: () => ({ command: `sqlmap -u https://${host} --batch --level=1 --risk=1 --technique=BEUT`, duration_ms: 42000, exit_ok: true, timed_out: false, note: null, findings: [], facts: ['sqlmap: no injectable parameter found'] }),
    screenshot: () => ({ command: `chromium --headless --user-data-dir=… --proxy-server=http://127.0.0.1:9 --proxy-bypass-list=${host} --host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE ${host} --screenshot=… https://${host}`, duration_ms: 2100, exit_ok: true, timed_out: false, note: null, findings: [], facts: [`screenshot saved: ~/.config/vulnpilot/screenshots/${host}-1796354066.png (86 KB)`], artifacts: [`~/.config/vulnpilot/screenshots/${host}-1796354066.png`] }),
    testssl: () => ({ command: `testssl.sh --jsonfile … --quiet --ip one ${host}:443`, duration_ms: 61000, exit_ok: true, timed_out: false, note: null, findings: [F('high', 'Obsolete protocol SSLv3 offered', 'tls/443', 'testssl.sh: SSLv3: offered'), F('low', 'TLS: cipher_order', 'tls/443', 'testssl.sh: cipher_order: server does not enforce cipher order')], facts: ['SSLv3: offered', 'TLS1_2: offered', 'TLS1_3: offered with final', 'cert_notAfter: 2027-01-12'] }),
    subfinder: () => ({ command: `subfinder -d ${host}`, duration_ms: 3100, exit_ok: true, timed_out: false, note: null, findings: [], facts: [`subdomain www.${host}`, `subdomain api.${host}`, `subdomain mail.${host}`, `subdomain legacy.${host}`] }),
  };
  const r = (out[tool] ?? (() => ({ command: `${tool} ${host}`, duration_ms: 1200, exit_ok: true, timed_out: false, note: null, findings: [], facts: [`${tool} ran against ${host}`] })))();
  return { ...r, artifacts: r.artifacts ?? [] };
}

import type { IntelReport, IntelSource, LocalToolInfo } from './types';
const LOCAL_MOCK: LocalToolInfo[] = [
  { id: 'gitleaks', summary: 'committed secrets in a project folder (values are always redacted)', installed: true, network: false },
  { id: 'trivy', summary: 'vulnerable packages, risky config and secrets in a project folder', installed: true, network: true },
  { id: 'grype', summary: 'vulnerable packages in a project folder (offline DB after the first update)', installed: false, network: true },
];
export const toolsLocalList = (): LocalToolInfo[] => LOCAL_MOCK.map((t) => ({ ...t }));
export function toolsRunLocal(tool: string, folder: string): ToolOutcome {
  const t = LOCAL_MOCK.find((x) => x.id === tool);
  if (!t) throw new Error(`no such tool: ${tool}`);
  if (!t.installed) throw new Error(`${tool} is not installed.`);
  if (!folder.trim()) throw new Error('choose a project folder first');
  const label = folder.split('/').filter(Boolean).pop() ?? 'project';
  const F = (sev: Sev, title: string, endpoint: string, note: string): ToolOutcome['findings'][number] => ({ check_id: tool, title, severity: sev, host: label, endpoint, remediation: 'Rotate the credential and remove it from the code and history.', evidence: { request: `${tool} on ${label}`, note, snippet: null } });
  return tool === 'gitleaks'
    ? { command: `gitleaks detect --source ${folder} --no-git --redact …`, duration_ms: 1400, exit_ok: true, timed_out: false, note: null, artifacts: [], findings: [F('high', 'Secret committed: AWS Access Key', 'config/deploy.js:12', 'gitleaks rule aws-access-token matched at config/deploy.js:12. The value is redacted.')], facts: ['gitleaks: 1 secret(s) found'] }
    : { command: `trivy fs --quiet --format json ${folder}`, duration_ms: 5200, exit_ok: true, timed_out: false, note: null, artifacts: [], findings: [F('high', 'lodash 4.17.15: CVE-2020-8203', 'package-lock.json', 'prototype pollution (package-lock.json). Fixed in 4.17.19.'), F('medium', 'Root user', 'Dockerfile', 'Image runs as root')], facts: ['trivy: 2 issue(s) found'] };
}

export function mockIntel(host: string, sources: IntelSource[]): IntelReport {
  const use: IntelSource[] = sources.length ? sources : ['ct', 'wayback', 'common_crawl'];
  const label = { ct: 'crt.sh (certificate transparency)', wayback: 'Wayback Machine', common_crawl: 'Common Crawl' } as const;
  const names = use.includes('ct') ? [host, `www.${host}`, `api.${host}`, `staging.${host}`, `legacy-admin.${host}`, `vpn.${host}`] : [];
  const urls = use.includes('wayback') ? [
    { url: `https://${host}/backup.sql`, status: 200, source: 'wayback' as const, why: 'a file type that often holds secrets or backups' },
    { url: `https://${host}/api/export?token=[redacted]`, status: 200, source: 'wayback' as const, why: 'a credential-like value in the query string' },
    { url: `https://${host}/about`, status: 200, source: 'wayback' as const, why: null },
  ] : [];
  const f = (sev: Sev, title: string, note: string, snippet: string | null) => ({ check_id: 'intel-ct', title, severity: sev, host, endpoint: '/', remediation: 'Check each is intended and maintained.', evidence: { request: `public records for ${host}`, note, snippet } });
  return {
    host, domain: host.split('.').slice(-2).join('.'), wildcard_certs: 0,
    sources: use.map((s) => ({ source: s, label: label[s], ok: true, count: s === 'ct' ? names.length : urls.length, error: null })),
    names, unscoped: names.filter((n) => n !== host && n !== `www.${host}`), urls,
    findings: [
      ...(names.length ? [f('info', 'Host names under your domain that are not in your scope file', `${names.length - 2} name(s) appear in public certificate-transparency logs but are not in your scope file.`, names.slice(2).join('\n')), f('low', 'Non-production or admin host names are public', '3 certificate name(s) suggest staging, admin or internal systems.', `staging.${host}\nlegacy-admin.${host}\nvpn.${host}`)] : []),
      ...(urls.length ? [{ ...f('medium', 'Credentials may be exposed in archived URLs', '2 archived URL(s) for this host look sensitive.', urls.slice(0, 2).map((u) => u.url).join('\n')), check_id: 'intel-archive' }] : []),
    ],
  };
}

// ---- Stack ---------------------------------------------------------------------------------------------------
const proof = (source: string, detail: string, matched: string, confidence: number) => ({ source, detail, matched, confidence });
const tech = (name: string, category: string, version: string | null, confidence: number, evidence: StackTech['evidence'], over: Partial<StackTech> = {}): StackTech =>
  ({ name, category, version, confidence, inferred: false, third_party: category === 'Third party', evidence, eol: null, newer_branch: null, cves: [], ...over });
const br = (branch: string, released: string | null, eol: string | null, you: string, latest: string) => ({ branch, released, eol, you: branch === you, latest: branch === latest });
const life = (you: string, rows: [string, string | null, string | null][]): StackTech['lifecycle'] => {
  const r = rows.find((x) => x[0] === you)!;
  return { branch: you, released: r[1], eol: r[2], ladder: rows.map(([b, a, e]) => br(b, a, e, you, rows[rows.length - 1][0])) };
};
const PHP_ROWS: [string, string, string][] = [['7.2', '2017-11-30', '2020-11-30'], ['7.3', '2018-12-06', '2021-12-06'], ['7.4', '2019-11-28', '2022-11-28'], ['8.0', '2020-11-26', '2023-11-26'], ['8.1', '2021-11-25', '2025-12-31'], ['8.2', '2022-12-08', '2026-12-31'], ['8.3', '2023-11-23', '2027-12-31'], ['8.4', '2024-11-21', '2028-12-31']];
const JQ_ROWS: [string, string, null][] = [['1.12', '2016-05-20', null], ['2.2', '2016-05-20', null], ['3.5', '2020-04-10', null], ['3.6', '2021-03-02', null], ['3.7', '2023-05-11', null]];
const nginxOld = () => tech('nginx', 'Web server', '1.18.0', 90, [proof('response header', 'server: nginx/1.18.0 (Ubuntu)', 'nginx/1.18.0', 90)],
  { cves: [{ id: 'CVE-2021-23017', severity: 'high', summary: 'resolver off-by-one', kev: false }] });
const phpOld = () => tech('PHP', 'Language', '7.4.3', 97, [proof('response header', 'x-powered-by: PHP/7.4.3', 'PHP/7.4.3', 92), proof('cookie name', 'Set-Cookie: PHPSESSID=…', 'PHPSESSID', 70)], { eol: '2022-11-28', lifecycle: life('7.4', PHP_ROWS) });
const jq = (v: string, over: Partial<StackTech> = {}) => {
  const b = v.split('.').slice(0, 2).join('.');
  return tech('jQuery', 'Front end', v, 95, [proof('asset url', `/wp-includes/js/jquery/jquery-${v}.min.js`, `jquery-${v}.min.js`, 95)], { lifecycle: JQ_ROWS.some((r) => r[0] === b) ? life(b, JQ_ROWS) : null, ...over });
};
const cf = () => tech('Cloudflare', 'Edge', null, 99, [proof('response header', 'cf-ray: 8f3a-FRA', 'cf-ray', 95), proof('dns NS', 'ns1.ns.cloudflare.com.', 'ns.cloudflare.com.', 70)]);
const gws = () => tech('Google Workspace', 'Email', null, 98, [proof('dns MX', '1 aspmx.l.google.com.', 'aspmx.l.google.com.', 95)]);
const hotjar = () => tech('Hotjar', 'Third party', null, 98, [proof('asset url', 'https://static.hotjar.com/c/hotjar-3412345.js?sv=6', '//static.hotjar.com/', 98)]);
const at = (n: number) => iso(n);

export function mockStack(): StackView {
  const sites: StackReport[] = [
    { host: 'example.com', at: at(0), notes: [], changes: [], techs: [cf(), gws(), jq('3.7.1'), tech('nginx', 'Web server', '1.25.3', 90, [proof('response header', 'server: nginx/1.25.3', 'nginx/1.25.3', 90)])] },
    { host: 'app.example.com', at: at(0), notes: [], changes: [], techs: [
      nginxOld(), tech('Ubuntu', 'Operating system', null, 80, [proof('response header', 'server: nginx/1.18.0 (Ubuntu)', '(Ubuntu)', 80)], { inferred: true }), phpOld(),
      tech('WordPress', 'CMS', '6.1.1', 99, [proof('html', 'page body', '<meta name="generator" content="WordPress 6.1.1', 97), proof('asset url', '/wp-includes/js/jquery/jquery.min.js', '/wp-includes/', 85)], { cves: [{ id: 'CVE-2023-2745', severity: 'medium', summary: 'path traversal', kev: false }] }),
      tech('WooCommerce', 'App', '7.2.0', 96, [proof('asset url', '/wp-content/plugins/woocommerce/assets/css/woocommerce.css?ver=7.2.0', '/wp-content/plugins/woocommerce/', 85)]),
      jq('3.4.1', { newer_branch: '3.7', cves: [{ id: 'CVE-2020-11022', severity: 'medium', summary: 'XSS in htmlPrefilter', kev: false }, { id: 'CVE-2020-11023', severity: 'medium', summary: 'XSS in option elements', kev: false }] }),
      tech('Bootstrap', 'Front end', '4.3.1', 92, [proof('asset url', '/static/bootstrap-4.3.1.min.css', 'bootstrap-4.3.1.min.css', 92)], { eol: '2023-01-01', newer_branch: '5.3', lifecycle: life('4', [['2', '2012-01-31', '2013-08-19'], ['3', '2013-08-19', '2019-07-24'], ['4', '2018-01-18', '2023-01-01'], ['5', '2021-05-05', null]]) }),
      cf(), gws(), hotjar(),
      tech('Stripe.js', 'Third party', null, 98, [proof('asset url', 'https://js.stripe.com/v3/', '//js.stripe.com/', 98)]),
    ] },
    { host: 'staging.example.com', at: at(1), notes: [], changes: [], techs: [
      tech('Apache httpd', 'Web server', '2.4.49', 90, [proof('response header', 'server: Apache/2.4.49 (Unix)', 'Apache/2.4.49', 90)], { cves: [{ id: 'CVE-2021-41773', severity: 'critical', summary: 'path traversal and RCE', kev: true }] }),
      phpOld(), jq('1.12.4', { newer_branch: '3.7', cves: [{ id: 'CVE-2015-9251', severity: 'medium', summary: 'XSS on cross-domain ajax', kev: false }] }),
    ] },
    { host: 'blog.example.com', at: at(1), notes: [], changes: [], techs: [
      cf(), tech('nginx', 'Web server', '1.25.3', 90, [proof('response header', 'server: nginx/1.25.3', 'nginx/1.25.3', 90)]),
      tech('PHP', 'Language', null, 70, [proof('cookie name', 'Set-Cookie: PHPSESSID=…', 'PHPSESSID', 70)], { inferred: true }),
      tech('WordPress', 'CMS', '6.4.2', 99, [proof('html', 'page body', '<meta name="generator" content="WordPress 6.4.2', 97)]), jq('3.6.0', { newer_branch: '3.7' }), hotjar(),
    ] },
  ];
  const changes: StackView['changes'] = [
    { host: 'app.example.com', at: at(0), kind: 'appeared', name: 'Hotjar', category: 'Third party', from: null, to: null, detail: 'new third-party script; confirm someone added it on purpose' },
    { host: 'example.com', at: at(0), kind: 'version', name: 'nginx', category: 'Web server', from: '1.25.2', to: '1.25.3', detail: '1.25.2 → 1.25.3' },
    { host: 'blog.example.com', at: at(1), kind: 'hidden', name: 'PHP', category: 'Language', from: '8.2.12', to: null, detail: 'no longer announces its version; still detected from other signals' },
    { host: 'staging.example.com', at: at(5), kind: 'downgrade', name: 'jQuery', category: 'Front end', from: '3.6.0', to: '1.12.4', detail: 'an older version than before: a stale deploy or a rollback' },
    { host: 'example.com', at: at(5), kind: 'removed', name: 'Universal Analytics', category: 'Third party', from: null, to: null, detail: 'no longer detected' },
  ];
  return { sites, changes };
}

export function mockCrawl(host: string): CrawlOutcome {
  const c = (name: string, version: string, how: string, source: string) => ({ ecosystem: 'npm', name, version, how, source });
  const files = ['/', '/about', '/pricing', '/static/app.4f1c.js', '/static/app.4f1c.js.map', '/static/vendor.js', '/static/site.css', '/package.json'];
  return {
    report: {
      host, stopped: false, total_bytes: 2_480_000, mirror_dir: `~/.config/vulnpilot/crawl/${host}`,
      pages: files.map((f, i) => ({ url: `https://${host}${f}`, status: 200, bytes: 4000 + i * 91000, kind: f.endsWith('.js') ? 'js' : f.endsWith('.css') ? 'css' : f.endsWith('.map') ? 'map' : f.endsWith('.json') ? 'json' : 'html', saved: `site/${host}${f === '/' ? '/index.html' : f}` })),
      packages: [c('jquery', '3.4.1', 'library banner', '/static/vendor.js'), c('lodash', '4.17.15', 'CDN url', '/'), c('moment', '2.29.1', 'source map package.json', '/static/app.4f1c.js.map'), c('axios', '0.21.1', 'source map path', '/static/app.4f1c.js.map'), c('express', '4.17.1', 'exposed manifest', 'package.json')],
      unversioned: ['left-pad', 'classnames'], external_hosts: ['cdn.jsdelivr.net', 'js.stripe.com', 'www.googletagmanager.com'],
      notes: ['1 manifest file(s) exposed: package.json'],
      findings: [
        { check_id: 'crawl-manifest', title: 'Dependency manifest is public: package.json', severity: 'medium', host, endpoint: '/package.json', evidence: { request: 'GET /package.json', note: '5 packages with versions are readable by anyone', snippet: null }, remediation: 'Stop serving build and dependency files: keep them out of the web root.' },
        { check_id: 'crawl-sourcemap', title: 'Source maps are public (1 file)', severity: 'low', host, endpoint: '/', evidence: { request: 'GET /static/app.4f1c.js.map', note: 'e.g. /static/app.4f1c.js.map', snippet: null }, remediation: 'Do not publish source maps to production, or restrict them.' },
      ],
    },
    audit_scan_id: 43, vulnerable: 3, kev: 0, audit_notes: [],
  };
}
