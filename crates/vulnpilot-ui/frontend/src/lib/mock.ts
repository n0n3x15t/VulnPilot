// Stand-in for the Rust commands when the page runs in a plain browser (`npm run dev`, screenshots, tests).
// Never used inside the real app. The data is invented and includes hostile-looking strings on purpose:
// the UI must show them as inert text.
import type {
  AddTargetResult, TorStatus, DiffView, FindingDetail, ReconReport, ReconTool, FindingRow, HistoryRow, KevFeed, Overview, OwnershipInfo, PackagesView,
  ScanDone, ScanEvent, ScanOptions, ScopeState, TargetRow,
} from './types';

const iso = (daysAgo: number) => new Date(Date.UTC(2026, 11, 1, 9, 12) - daysAgo * 86400000).toISOString();

const f = (
  key: string, host: string, endpoint: string, check_id: string, title: string, severity: FindingRow['severity'],
  score: number, kev = false, cve: string | null = null, age = 3, source: FindingRow['source'] = 'host',
): FindingRow => ({
  key, source, host, endpoint, location: host.startsWith('deps:') ? `${host.slice(5)} · ${endpoint}` : `${host}${endpoint}`, check_id, title, severity, score, kev, cve,
  tier: check_id.startsWith('api') ? 'active' : 'passive', first_seen: iso(age), age_days: age,
});

export const FINDINGS: FindingRow[] = [
  f('k1', 'staging.example.com', '/', 'software-fingerprint', 'apache httpd 2.4.49 path traversal', 'critical', 15, true, 'CVE-2021-41773', 12),
  f('k2', 'deps:marketing-site', 'composer:facade/ignition@2.5.1', 'dependency-vuln', 'facade/ignition remote code execution', 'critical', 15, true, 'CVE-2021-3129', 30, 'dependency'),
  f('c1', 'example.com', '/.env', 'exposed-files', 'Exposed environment file containing secrets', 'critical', 12, false, null, 2),
  f('h1', 'app.example.com', '/api', 'cors', 'CORS reflects any origin with credentials', 'high', 8.4, false, null, 9),
  f('h2', 'app.example.com', '/api/contacts', 'api-auth-missing', 'Unauthenticated API returns records', 'high', 8.4, false, null, 1),
  f('m1', 'example.com', '/', 'security-headers', 'Missing Content-Security-Policy', 'medium', 5, false, null, 44),
  f('m2', 'app.example.com', '/', 'cookie-flags', 'Session cookie without Secure/HttpOnly', 'medium', 5, false, null, 20),
  f('x1', 'blog.example.com', '/<img src=x onerror=alert(1)>', 'info-disclosure', '<script>alert("xss")</script> in error page', 'low', 2.5, false, null, 5),
  f('l1', 'deps:marketing-site', 'npm:lodash@4.17.15', 'dependency-vuln', 'lodash prototype pollution', 'high', 7.5, false, 'CVE-2020-8203', 60, 'dependency'),
  f('i1', 'example.com', '/', 'surface-map', 'Server header discloses version', 'info', 1, false, null, 80),
];

const counts = { critical: 3, high: 3, medium: 2, low: 1, info: 1 };

export const OVERVIEW: Overview = {
  counts, total_open: 10, kev_open: 2,
  kev_matches: [
    { cve: 'CVE-2021-41773', kind: 'host', subject: 'apache httpd 2.4.49', location: 'staging.example.com', fixed_version: '2.4.51', due_date: '2026-12-12', required_action: 'Apply updates per vendor instructions.', ransomware: false, epss: 0.97 },
    { cve: 'CVE-2021-3129', kind: 'package', subject: 'facade/ignition 2.5.1', location: 'marketing-site/composer.lock', fixed_version: '2.5.2', due_date: '2026-12-05', required_action: 'Upgrade to a fixed version.', ransomware: true, epss: 0.94 },
  ],
  kev_catalog_size: 1412,
  last_scan: { id: 42, started_at: iso(0), finished_at: iso(0), mode: 'passive', host_count: 4, new: 5, resolved: 3, escalated: 1, unreachable: 0 },
  top: FINDINGS.slice(0, 6), scanned_hosts: 4,
  trend: [12, 14, 13, 15, 11, 10, 9, 8].map((v, i) => ({ scan_id: 35 + i, started_at: iso(8 - i), critical_high: v, total: v + 7 })),
};

export const TARGETS: TargetRow[] = [
  { host: 'example.com', scheme: 'https', exposure: 'internet', data_sensitivity: 'high', active_ok: false, last_scan_id: 42, last_scan_at: iso(0), reachable: true, open_critical: 1, open_high: 0, open_total: 3, ownership: 'token issued' },
  { host: 'app.example.com', scheme: 'https', exposure: 'internet', data_sensitivity: 'high', active_ok: true, last_scan_id: 42, last_scan_at: iso(0), reachable: true, open_critical: 0, open_high: 2, open_total: 4, ownership: 'token issued' },
  { host: 'staging.example.com', scheme: 'https', exposure: 'internet', data_sensitivity: 'medium', active_ok: true, last_scan_id: 42, last_scan_at: iso(0), reachable: true, open_critical: 1, open_high: 0, open_total: 1, ownership: 'no token yet' },
  { host: 'wiki.internal.example.com', scheme: 'https', exposure: 'internal', data_sensitivity: 'low', active_ok: false, last_scan_id: null, last_scan_at: null, reachable: null, open_critical: 0, open_high: 0, open_total: 0, ownership: 'no token yet' },
];

export const KEV: KevFeed = {
  total: 1412, synced: true, match_count: 2,
  entries: [
    ...OVERVIEW.kev_matches.map((m, i) => ({
      cve: m.cve, vendor: i ? 'Laravel' : 'Apache', product: i ? 'Ignition' : 'HTTP Server',
      name: i ? 'Laravel Ignition RCE' : 'Apache HTTP Server path traversal',
      description: 'A flaw allows an attacker to map URLs to files outside the expected document root.',
      date_added: '2021-11-03', due_date: m.due_date, ransomware: m.ransomware,
      required_action: m.required_action ?? '', affects_you: true, matches: [m],
    })),
    { cve: 'CVE-2026-1111', vendor: 'Example', product: 'Widget', name: 'Widget auth bypass', description: 'Not something you run.', date_added: '2026-11-30', due_date: '2026-12-21', ransomware: false, required_action: 'Apply updates.', affects_you: false, matches: [] },
    { cve: 'CVE-2026-0999', vendor: 'Example', product: 'Gadget', name: 'Gadget RCE', description: 'Not something you run.', date_added: '2026-11-28', due_date: '2026-12-19', ransomware: true, required_action: 'Apply updates.', affects_you: false, matches: [] },
  ],
};

// A realistic bulk of catalog entries (long names, many rows) so layout problems show up in the mock too.
for (let i = 0; i < 60; i++) {
  KEV.entries.push({
    cve: `CVE-2026-${61500 + i * 37}`, vendor: ['Rejetto', 'TYPO3', 'Drupal', 'OSGeo', 'Microsoft Windows'][i % 5],
    product: ['HTTP File Server (HFS)', 'TYPO3 CMS', 'Drupal Core', 'GeoServer', 'Common Log File System Driver'][i % 5],
    name: `${['Rejetto HTTP File Server (HFS)', 'TYPO3 CMS', 'Drupal Core', 'OSGeo GeoServer', 'Microsoft Windows Common Log File System (CLFS) Driver'][i % 5]} ${['Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)', 'Information Disclosure', 'Improper Check for Unusual or Exceptional Conditions', 'XML Injection', 'Elevation of Privilege'][i % 5]} Vulnerability`,
    description: 'x', date_added: '2026-11-30', due_date: '2026-12-21', ransomware: i % 7 === 0, required_action: 'Apply updates.', affects_you: false, matches: [],
  });
}

export const PACKAGES: PackagesView = {
  last_audit_at: iso(1),
  projects: [
    {
      project: 'marketing-site', vulnerable: 2, outdated: 2, kev: 1,
      rows: [
        { project: 'marketing-site', ecosystem: 'Packagist', name: 'facade/ignition', installed: '2.5.1', exact: true, status: 'vulnerable', severity: 'critical', kev: true, advisories: ['CVE-2021-3129', 'GHSA-xxxx'], vulnerable_range: '< 2.5.2', upgrade_to: '2.5.2', source_file: 'composer.lock', age_days: 30 },
        { project: 'marketing-site', ecosystem: 'npm', name: 'lodash', installed: '4.17.15', exact: true, status: 'vulnerable', severity: 'high', kev: false, advisories: ['CVE-2020-8203'], vulnerable_range: '< 4.17.19', upgrade_to: '4.17.21', source_file: 'package-lock.json', age_days: 60 },
        { project: 'marketing-site', ecosystem: 'npm', name: 'left-pad', installed: '1.1.0', exact: true, status: 'outdated', severity: 'info', kev: false, advisories: [], vulnerable_range: null, upgrade_to: '1.3.0', source_file: 'package-lock.json', age_days: 200 },
        { project: 'marketing-site', ecosystem: 'PyPI', name: 'requests', installed: '2.25.0', exact: true, status: 'outdated', severity: 'info', kev: false, advisories: [], vulnerable_range: null, upgrade_to: '2.32.3', source_file: 'requirements.txt', age_days: 90 },
      ],
    },
  ],
};

export const HISTORY: HistoryRow[] = [42, 41, 40, 39].map((id, i) => ({
  id, started_at: iso(i * 2), finished_at: iso(i * 2), mode: i === 2 ? 'audit' : i === 1 ? 'active' : 'passive', host_count: 4,
  counts: { critical: 3 - (i % 2), high: 3, medium: 2, low: 1, info: 1 }, new: [5, 1, 0, 8][i], resolved: [3, 2, 0, 0][i],
  escalated: [1, 0, 0, 0][i], unreachable: 0,
}));

export const DIFF: DiffView = {
  scan_id: 42,
  hosts: [
    { host: 'app.example.com', assessed: true, first_scan: false, new: [FINDINGS[3], FINDINGS[4]], resolved: [FINDINGS[6]], escalated: [{ row: FINDINGS[2], from: 'high', became_kev: false }], still_open: 1, unverified: 0 },
    { host: 'blog.example.com', assessed: false, first_scan: false, new: [], resolved: [], escalated: [], still_open: 0, unverified: 2 },
  ],
};

export const OWNERSHIP: OwnershipInfo = {
  hostname: 'staging.example.com', record_name: '_vulnpilot-verify.staging.example.com',
  alt_record_name: '_vulnpilot-verify.example.com', txt_value: 'vulnpilot-verify=7f3a9c1e5b2d4a60',
};

export const SCOPE: ScopeState = {
  path: '~/.config/vulnpilot/scope.yaml', error: null, searched: [], rate_limit_per_sec: 5, max_concurrency: 2,
  require_ownership_proof: true, host_count: 4,
};

export function detail(key: string): FindingDetail | null {
  const row = FINDINGS.find((x) => x.key === key);
  if (!row) return null;
  return {
    row, request: `GET https://${row.host}${row.endpoint}`,
    note: row.check_id === 'exposed-files' ? 'HTTP 200 and the content matches an environment file. Secrets detected: DB_PASSWORD present (len 14).' : 'Observed in a single read-only request.',
    snippet: row.check_id === 'exposed-files' ? 'APP_NAME=demo\nDB_PASSWORD=[redacted, len 14]' : row.title.includes('<script>') ? '<script>alert("xss")</script>' : null,
    remediation: 'Fix it at the source; rotate anything that was exposed; re-scan to confirm.', report_scan_id: 42,
  };
}

/** Fake scan: emits the same events the Rust pipeline does. Returns a canceller. */
export function simulateScan(opts: ScanOptions, emit: (e: ScanEvent) => void, done: (d: ScanDone) => void): () => void {
  let stopped = false;
  const timers: number[] = [];
  const checks = ['security-headers', 'cors', 'exposed-files', 'cookie-flags', 'software-fingerprint', 'wp-user-enum', 'email-dns', 'origin-exposure'];
  const hosts = opts.hosts;
  let t = 0;
  const at = (ms: number, fn: () => void) => { t += ms; timers.push(window.setTimeout(() => !stopped && fn(), t)); };
  at(100, () => emit({ type: 'started', hosts, active: opts.active }));
  hosts.forEach((h) => {
    at(250, () => emit({ type: 'host_started', host: h }));
    checks.forEach((c, i) => {
      at(140, () => emit({ type: 'check_started', host: h, check: c }));
      at(120, () => emit({ type: 'check_finished', host: h, check: c, findings: i % 3 === 0 ? 1 : 0 }));
    });
    at(150, () => emit({ type: 'host_finished', host: h, reachable: true, findings: 3 }));
  });
  if (opts.nuclei) {
    at(200, () => emit({ type: 'nuclei_started', tier: 'safe', targets: hosts.length }));
    at(600, () => emit({ type: 'nuclei_finished', tier: 'safe', findings: 1, requests: 212, blocked: 0, completed: true }));
  }
  at(200, () => emit({ type: 'saved', scan_id: 43 }));
  at(100, () => {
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
  const t = tools.length ? tools : (['dns', 'http', 'files', 'methods'] as ReconTool[]);
  return {
    host, tools: t, stopped: false,
    dns: t.includes('dns') ? {
      addresses: ['192.0.2.7', '2001:db8::7'], cname: [], ns: ['ns1.example-dns.net.', 'ns2.example-dns.net.'], mx: ['10 mail.example.com.'],
      txt: ['v=spf1 include:_spf.example.net -all', 'google-site-verification=abc'], caa: ['0 issue "letsencrypt.org"'], soa: ['ns1.example-dns.net. hostmaster.example.com. 2026113001 7200 3600 1209600 3600'],
      spf: 'v=spf1 include:_spf.example.net -all', dmarc: 'v=DMARC1; p=none', errors: [],
    } : null,
    http: t.includes('http') ? {
      chain: [{ url: `http://${host}/`, status: 301, location: `https://${host}/`, note: null }, { url: `https://${host}/`, status: 302, location: 'https://evil.invalid/<script>alert(1)</script>', note: 'not followed: blocked: evil.invalid is not in scope' }],
      final_url: null, status: null, title: null, server: 'nginx/1.18.0', powered_by: 'PHP/7.4.3', content_type: 'text/html',
      technologies: ['nginx 1.18.0 (Server header)', 'PHP 7.4.3 (X-Powered-By header)'], cookies: ['PHPSESSID'], security_headers: ['strict-transport-security', 'x-content-type-options'], errors: [],
    } : null,
    files: t.includes('files') ? [
      { path: '/robots.txt', found: true, status: 200, summary: ['2 disallowed path(s)', 'disallow /admin', 'disallow /tmp', 'sitemap https://' + host + '/sitemap.xml'] },
      { path: '/sitemap.xml', found: false, status: 404, summary: [] },
      { path: '/.well-known/security.txt', found: true, status: 200, summary: ['Contact: mailto:security@example.com', 'Expires: 2027-01-01T00:00:00Z'] },
    ] : [],
    methods: t.includes('methods') ? { allow: ['GET', 'HEAD', 'OPTIONS', 'PUT'], risky: ['PUT'], errors: [] } : null,
  };
}

/** Browser-only stand-in for adding a site: same input rules as the Rust side (the real check lives there). */
export function mockAddTarget(input: string, activeOk: boolean): AddTargetResult {
  const t = input.trim();
  if (!t) throw new Error('enter a website address, for example https://example.com');
  let u: URL;
  try { u = new URL(t.includes('://') ? t : `https://${t}`); } catch { throw new Error('that does not look like a valid website address'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error(`only http and https sites can be tested (got ${u.protocol}//)`);
  if (u.username || u.password) throw new Error('remove the username/password from the address');
  if (!u.hostname.includes('.') && u.hostname !== 'localhost') throw new Error(`${u.hostname} is not a full host name (expected something like example.com)`);
  const host = u.host.toLowerCase();
  const added = !TARGETS.some((x) => x.host === host);
  if (added) TARGETS.push({ host, scheme: u.protocol === 'http:' ? 'http' : 'https', exposure: 'internet', data_sensitivity: 'medium', active_ok: activeOk, last_scan_id: null, last_scan_at: null, reachable: null, open_critical: 0, open_high: 0, open_total: 0, ownership: 'no token yet' });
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
    const ok = /^(127\.0\.0\.1|\[::1\]):\d+$/.test((socks ?? '127.0.0.1:9050').trim());
    torStatus = ok
      ? { enabled: true, mode, state: 'ready', progress: 1, message: `using your Tor at ${socks ?? '127.0.0.1:9050'}. All traffic goes through it`, socks: `socks5h://${socks ?? '127.0.0.1:9050'}` }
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
