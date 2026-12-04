// Mirrors the serde view models in vulnpilot-core/src/ui_api.rs. Everything text-valued here can originate
// from a scanned site, so it is untrusted: render it as text only.
export type Sev = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface SeverityCounts { critical: number; high: number; medium: number; low: number; info: number }

export interface ScopeState {
  path: string; error: string | null; searched: string[];
  rate_limit_per_sec: number; max_concurrency: number; require_ownership_proof: boolean; host_count: number;
}

export interface FindingRow {
  key: string; source: 'host' | 'dependency'; host: string; endpoint: string; location: string;
  check_id: string; title: string; severity: Sev; score: number; kev: boolean; cve: string | null; epss: number | null;
  tier: 'active' | 'passive'; first_seen: string; age_days: number;
}

export interface FindingDetail {
  row: FindingRow; request: string; note: string; snippet: string | null; remediation: string;
  score_base: number; score_context: number; score_exploit: number;
  report_scan_id: number | null;
}

export interface KevMatchRow {
  cve: string; kind: 'host' | 'package'; subject: string; location: string; fixed_version: string | null;
  due_date: string | null; required_action: string | null; ransomware: boolean; epss: number | null;
}

export interface ScanBrief {
  id: number; started_at: string; finished_at: string; mode: string; host_count: number;
  new: number; resolved: number; escalated: number; unreachable: number;
}

export interface TrendPoint { scan_id: number; started_at: string; critical_high: number; total: number }

export interface Overview {
  counts: SeverityCounts; total_open: number; kev_open: number; kev_matches: KevMatchRow[];
  kev_catalog_size: number; last_scan: ScanBrief | null; top: FindingRow[]; trend: TrendPoint[]; scanned_hosts: number;
}

export interface TargetRow {
  host: string; scheme: string; exposure: 'internet' | 'internal'; data_sensitivity: 'high' | 'medium' | 'low';
  active_ok: boolean; last_scan_id: number | null; last_scan_at: string | null; reachable: boolean | null;
  open_critical: number; open_high: number; open_total: number; ownership: string;
}

export interface OwnershipInfo { hostname: string; record_name: string; alt_record_name: string; txt_value: string }

export interface KevEntryRow {
  cve: string; vendor: string; product: string; name: string; description: string; date_added: string | null;
  due_date: string | null; ransomware: boolean; required_action: string; affects_you: boolean; matches: KevMatchRow[];
}
export interface KevFeed { total: number; synced: boolean; match_count: number; entries: KevEntryRow[] }

export interface PackageRow {
  project: string; ecosystem: string; name: string; installed: string; exact: boolean;
  status: 'vulnerable' | 'outdated'; severity: Sev; kev: boolean; advisories: string[];
  vulnerable_range: string | null; upgrade_to: string | null; source_file: string; age_days: number;
}
export interface ProjectView { project: string; vulnerable: number; outdated: number; kev: number; rows: PackageRow[] }
export interface PackagesView { projects: ProjectView[]; last_audit_at: string | null }

export interface HistoryRow {
  id: number; started_at: string; finished_at: string; mode: string; host_count: number;
  counts: SeverityCounts; new: number; resolved: number; escalated: number; unreachable: number; unverified: number;
}
export interface EscalationRow { row: FindingRow; from: Sev; became_kev: boolean }
export interface HostDiffView {
  host: string; assessed: boolean; first_scan: boolean; new: FindingRow[]; resolved: FindingRow[];
  escalated: EscalationRow[]; still_open: number; unverified: number;
}
export interface DiffView { scan_id: number; hosts: HostDiffView[] }

export interface ScanOptions { hosts: string[]; active: boolean; nuclei: boolean }

export type ScanEvent =
  | { type: 'started'; hosts: string[]; active: boolean }
  | { type: 'skipped'; host: string; reason: string }
  | { type: 'host_started'; host: string }
  | { type: 'check_started'; host: string; check: string }
  | { type: 'check_finished'; host: string; check: string; findings: number }
  | { type: 'host_finished'; host: string; reachable: boolean; findings: number }
  | { type: 'nuclei_started'; tier: string; targets: number }
  | { type: 'nuclei_finished'; tier: string; findings: number; requests: number; blocked: number; completed: boolean }
  | { type: 'nuclei_skipped'; reason: string }
  | { type: 'saved'; scan_id: number }
  | { type: 'finished'; findings: number; critical: number; high: number; stopped: boolean }
  | { type: 'request'; method: string; host: string; path: string; check: string; outcome: string };

export interface ScanResultView {
  scan_id: number | null; counts: SeverityCounts; new: number; resolved: number; escalated: number;
  incomplete: boolean; stopped: boolean; kev: number; notes: string[];
}
export type ScanDone = { ok: ScanResultView } | { error: string };

export type ReconTool = 'dns' | 'http' | 'tls' | 'headers' | 'page' | 'files' | 'methods' | 'email' | 'apispec' | 'takeover' | 'js' | 'cors' | 'favicon' | 'stack';
export interface DnsRecon { addresses: string[]; cname: string[]; ns: string[]; mx: string[]; txt: string[]; caa: string[]; soa: string[]; spf: string | null; dmarc: string | null; mta_sts: string | null; tls_rpt: string | null; bimi: string | null; errors: string[] }
export interface Hop { url: string; status: number; location: string | null; note: string | null }
export interface HttpRecon {
  chain: Hop[]; final_url: string | null; status: number | null; title: string | null; server: string | null; powered_by: string | null;
  content_type: string | null; technologies: string[]; cookies: string[]; security_headers: string[]; edge: string[]; cookie_flags: CookieInfo[]; errors: string[];
}
export interface FileRecon { path: string; found: boolean; status: number | null; summary: string[] }
export interface MethodsRecon { allow: string[]; risky: string[]; errors: string[] }
export interface CookieInfo { name: string; secure: boolean; http_only: boolean; same_site: string | null; persistent: boolean; domain: string | null }
export interface TlsRecon { subject: string; issuer: string; sans: string[]; not_before: string; not_after: string; days_left: number; self_signed: boolean; name_match: boolean; signature: string; key: string; serial: string; warnings: string[]; errors: string[] }
export interface HeaderCheck { name: string; status: 'good' | 'weak' | 'missing' | 'info'; value: string | null; note: string }
export interface HeadersRecon { grade: string; checks: HeaderCheck[] }
export interface FormInfo { action: string; method: string; inputs: number; password: boolean; file_upload: boolean }
export interface ScriptInfo { src: string; third_party: boolean; integrity: boolean }
export interface PageRecon { forms: FormInfo[]; scripts: ScriptInfo[]; inline_scripts: number; iframes: string[]; internal_paths: string[]; internal_links: number; external_hosts: string[]; notes: string[] }
export interface EmailRecon { spf: string | null; spf_lookups: number; spf_all: string | null; dmarc: string | null; dmarc_policy: string | null; dmarc_pct: number | null; dkim_selectors: string[]; notes: string[] }
export interface ApiSpecHit { path: string; status: number; kind: string }
export interface TakeoverResult { cname: string[]; provider: string | null; vulnerable: boolean; note: string }
export interface JsRecon { scripts_analysed: number; libraries: string[]; endpoints: string[]; secret_hits: string[] }
export interface ReconFinding { check_id: string; title: string; severity: Sev; host: string; endpoint: string; remediation: string; evidence: { request: string; note: string; snippet: string | null } }
export type ScriptChange = { kind: 'added'; src: string; third_party: boolean; integrity: boolean } | { kind: 'removed'; src: string } | { kind: 'integrity_lost'; src: string };
export interface CorsRow { path: string; kind: string; origin: string; acao: string | null; credentials: boolean; verdict: 'reflected' | 'wildcard' | 'not allowed' }
export interface CorsRecon { rows: CorsRow[]; errors: string[] }
export interface FaviconInfo { url: string; found: boolean; status: number | null; bytes: number; content_type: string | null; mmh3: number | null; sha256: string | null; shodan_query: string | null; note: string | null }
export interface ReconReport { host: string; tools: ReconTool[]; dns: DnsRecon | null; http: HttpRecon | null; tls: TlsRecon | null; headers: HeadersRecon | null; page: PageRecon | null; files: FileRecon[]; methods: MethodsRecon | null; email: EmailRecon | null; api_spec: ApiSpecHit[]; takeover: TakeoverResult | null; js: JsRecon | null; cors: CorsRecon | null; favicon: FaviconInfo | null; stack: StackReport | null; findings: ReconFinding[]; script_changes: ScriptChange[]; stopped: boolean }

// External security tools (nmap, httpx, dalfox, sqlmap, …)
export interface ToolInfo { id: string; summary: string; intensity: 'passive' | 'active'; installed: boolean; via_scan: boolean }
export interface ToolOutcome { command: string; duration_ms: number; exit_ok: boolean; timed_out: boolean; findings: ReconFinding[]; facts: string[]; note: string | null; artifacts: string[] }
export interface LocalToolInfo { id: string; summary: string; installed: boolean; network: boolean }

// Public-record lookups (certificate transparency, Wayback, Common Crawl)
export type IntelSource = 'ct' | 'wayback' | 'common_crawl';
export interface IntelSourceResult { source: IntelSource; label: string; ok: boolean; count: number; error: string | null }
export interface HistUrl { url: string; status: number | null; source: IntelSource; why: string | null }
export interface IntelReport { host: string; domain: string; sources: IntelSourceResult[]; names: string[]; unscoped: string[]; wildcard_certs: number; urls: HistUrl[]; findings: ReconFinding[] }

export interface AddTargetResult { host: string; scheme: 'http' | 'https'; added: boolean; scope_path: string; needs_ownership_proof: boolean }

export interface TorStatus { enabled: boolean; mode: 'embedded' | 'external'; state: 'off' | 'connecting' | 'ready' | 'error'; progress: number; message: string; socks: string | null }
export interface TorSettings { enabled: boolean; mode: 'embedded' | 'external'; socks: string | null }

// ---- Traffic ----
export interface TrafficIssue { check: string; severity: Sev; title: string; detail: string; fix: string; per_site: boolean }
export interface TrafficEntrySummary { id: number; at: string; method: string; status: number; host: string; site: string; path: string; kind: string; size: number; duration_ms: number; worst: Sev | null; issues: number }
export interface TrafficEntry {
  id: number; at: string; method: string; scheme: string; host: string; port: number; path: string; status: number; kind: string; duration_ms: number;
  req_headers: [string, string][]; req_body: string | null; resp_headers: [string, string][]; resp_body: string | null; resp_size: number; body_note: string | null; issues: TrafficIssue[];
}
export interface TrafficCounters { recorded: number; passed_through: number; other_sites: number; not_covered: string[]; errors: number; issues: number }
export interface TrafficSettings { port: number; retention_days: number; keep_body_kb: number }
export interface TrafficCaStatus { exists: boolean; common_name: string | null; fingerprint: string | null; created: string | null; names: string[]; missing_names: string[]; trusted: boolean | null; path: string }
export interface TrafficStatus { running: boolean; address: string | null; ca: TrafficCaStatus; counters: TrafficCounters; settings: TrafficSettings; platform_can_trust: boolean }
export interface TrafficSaved { scan_id: number | null; sites: number; new: number; resolved: number; open: number }

// Stack (technology detection)
export interface StackProof { source: string; detail: string; matched: string; confidence: number }
export interface StackCve { id: string; severity: Sev; summary: string; kev: boolean }
export interface StackBranch { branch: string; released: string | null; eol: string | null; you: boolean; latest: boolean }
export interface StackLifecycle { branch: string; released: string | null; eol: string | null; ladder: StackBranch[] }
export interface StackTech { name: string; category: string; version: string | null; confidence: number; inferred: boolean; third_party: boolean; evidence: StackProof[]; eol: string | null; newer_branch: string | null; cves: StackCve[]; lifecycle?: StackLifecycle | null }
export interface StackChange { kind: 'appeared' | 'removed' | 'version' | 'downgrade' | 'hidden'; name: string; category: string; from: string | null; to: string | null; detail: string }
export interface StackReport { host: string; at: string; techs: StackTech[]; changes: StackChange[]; notes: string[] }
export interface StackChangeRecord extends StackChange { host: string; at: string }
export interface StackView { sites: StackReport[]; changes: StackChangeRecord[] }

// Crawl (mirror a site, audit the packages it ships)
export interface CrawlComponent { ecosystem: string; name: string; version: string; how: string; source: string }
export interface CrawlFile { url: string; status: number; bytes: number; kind: string; saved: string | null }
export interface CrawlReport { host: string; pages: CrawlFile[]; packages: CrawlComponent[]; unversioned: string[]; external_hosts: string[]; mirror_dir: string | null; total_bytes: number; notes: string[]; findings: ReconFinding[]; stopped: boolean }
export interface CrawlOutcome { report: CrawlReport; audit_scan_id: number | null; vulnerable: number; kev: number; audit_notes: string[] }
