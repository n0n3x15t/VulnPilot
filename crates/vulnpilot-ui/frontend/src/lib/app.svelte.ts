// Shared UI state: navigation, the selected site, dialogs, theme, Tor status, and the scan in progress
// (kept here so switching screens never loses a running scan's live view).
import { getCurrentWindow } from '@tauri-apps/api/window';
import { api, inTauri } from './api';
import { GENERATED_THEMES } from './themes.generated';
import type { ScanDone, ScanEvent, ScanOptions, TorStatus } from './types';

export const TABS = ['overview', 'targets', 'scan', 'findings', 'stack', 'packages', 'kev', 'history', 'recon', 'traffic', 'tools'] as const;
export type Tab = (typeof TABS)[number];
export const TAB_LABEL: Record<Tab, string> = { overview: 'Overview', targets: 'Targets', scan: 'Scan', findings: 'Findings', stack: 'Stack', packages: 'Packages', kev: 'KEV feed', history: 'History', recon: 'Recon', traffic: 'Traffic', tools: 'Tools' };

// The first four are hand-tuned in app.css; the rest are generated into themes.css by scripts/gen-themes.py.
const BUILTIN = [
  { id: 'graphite', label: 'Graphite', family: 'VulnPilot', note: 'dark, orange accent', dot: '#FF8A3D', bg: '#0E0F11', dark: true },
  { id: 'midnight', label: 'Midnight', family: 'VulnPilot', note: 'dark navy, blue accent', dot: '#7AA7FF', bg: '#0B0F1A', dark: true },
  { id: 'forest', label: 'Forest', family: 'VulnPilot', note: 'dark, green accent', dot: '#4ADE80', bg: '#0C100E', dark: true },
  { id: 'paper', label: 'Paper', family: 'VulnPilot', note: 'light', dot: '#C2410C', bg: '#F6F5F2', dark: false },
] as const;
export const THEMES = [...BUILTIN, ...GENERATED_THEMES] as const;
export type ThemeId = (typeof THEMES)[number]['id'];

export function loadTheme(): ThemeId {
  try {
    const v = localStorage.getItem('vulnpilot.theme');
    if (v && THEMES.some((t) => t.id === v)) return v as ThemeId;
  } catch { /* storage can be unavailable: use the default */ }
  return 'graphite';
}

/** The native window (title bar buttons, the area around the scrollbar) follows the theme too. */
export function applyWindowAppearance(t: ThemeId) {
  if (!inTauri) return;
  const th = THEMES.find((x) => x.id === t);
  if (!th) return;
  const w = getCurrentWindow();
  w.setTheme(th.dark ? 'dark' : 'light').catch(() => {});
  w.setBackgroundColor(th.bg).catch(() => {});
}

/** The stages a scan moves through, shown as a pipeline on Overview and Scan. */
export const PIPELINE = ['scope', 'checks', 'nuclei', 'save', 'report'] as const;

export interface CellState { state: 'running' | 'done'; findings: number }
export interface HostProgress { host: string; state: 'waiting' | 'running' | 'done' | 'skipped'; reachable: boolean | null; findings: number; reason?: string }
export interface ReqLine { id: number; t: string; method: string; host: string; path: string; check: string; outcome: string }
export interface Note { id: number; t: string; text: string; tone: string }

const clock = () => new Date().toTimeString().slice(0, 8);

class AppState {
  tab = $state<Tab>('overview');
  theme = $state<ThemeId>('graphite');
  /** `all`, a host, or `deps:<project>`: what Findings and Recon show. */
  site = $state('all');
  /** Recon, Tools and Stack work on one website: the shared site scope, or none while it is `all` or a package project. */
  get reconSite(): string | null { return this.site === 'all' || this.site.startsWith('deps:') ? null : this.site; }
  set reconSite(v: string | null) { if (v) { this.site = v; this.selectedFinding = null; } }
  selectedFinding = $state<string | null>(null);
  version = $state(0); // bumped when stored data may have changed, so screens reload
  toast = $state<string | null>(null);

  addOpen = $state(false);
  themeOpen = $state(false);
  torOpen = $state(false);
  paletteOpen = $state(false);
  tor = $state<TorStatus | null>(null);
  private torTimer: number | undefined;

  // scan in progress
  running = $state(false);
  scanHosts = $state<HostProgress[]>([]);
  checks = $state<string[]>([]);
  matrix = $state<Record<string, Record<string, CellState>>>({});
  requests = $state<ReqLine[]>([]);
  notes = $state<Note[]>([]);
  counters = $state({ requests: 0, blocked: 0, errors: 0, findings: 0 });
  startedAt = $state<number | null>(null);
  endedAt = $state<number | null>(null);
  result = $state<ScanDone | null>(null);
  scanOpts = $state<ScanOptions | null>(null);
  private n = 0;
  private wired = false;

  /** Which PIPELINE stage the running scan is in (-1 when idle), read off the events already received. */
  get stageIdx(): number {
    if (!this.running) return -1;
    const said = (p: string) => this.notes.some((n) => n.text.startsWith(p));
    if (said('saved')) return 3;
    if (said('nuclei')) return 2;
    return this.scanHosts.some((h) => h.state !== 'waiting') ? 1 : 0;
  }

  get dialogOpen() { return this.addOpen || this.themeOpen || this.torOpen || this.paletteOpen; }

  go(t: Tab) { this.tab = t; }
  openSite(id: string, tab: Tab = 'findings') { this.site = id; this.selectedFinding = null; if (tab === 'recon') this.reconSite = id; this.tab = tab; }
  openFinding(key: string, host?: string) { if (host) this.site = host; this.selectedFinding = key; this.tab = 'findings'; }
  say(msg: string) {
    this.toast = msg;
    setTimeout(() => { if (this.toast === msg) this.toast = null; }, 5000);
  }
  setTheme(t: ThemeId) {
    this.theme = t;
    document.documentElement.dataset.theme = t;
    applyWindowAppearance(t);
    try { localStorage.setItem('vulnpilot.theme', t); } catch { /* not persisted; still applied */ }
  }
  async refreshTor() {
    try { this.tor = await api.torStatus(); } catch { /* informational */ }
    clearTimeout(this.torTimer);
    if (this.tor?.state === 'connecting') this.torTimer = window.setTimeout(() => this.refreshTor(), 700);
  }

  async wire() {
    if (this.wired) return;
    this.wired = true;
    await api.onScanEvent((e) => this.onEvent(e));
    await api.onScanDone((d) => this.onDone(d));
    this.running = await api.scanRunning();
  }

  async start(opts: ScanOptions) {
    this.scanOpts = opts;
    this.scanHosts = opts.hosts.map((host) => ({ host, state: 'waiting', reachable: null, findings: 0 }));
    this.checks = [];
    this.matrix = {};
    this.requests = [];
    this.notes = [];
    this.counters = { requests: 0, blocked: 0, errors: 0, findings: 0 };
    this.result = null;
    this.startedAt = Date.now();
    this.endedAt = null;
    this.running = true;
    this.tab = 'scan';
    try {
      await api.startScan(opts);
    } catch (e) {
      this.running = false;
      this.result = { error: String(e) };
    }
  }

  async stop() {
    this.note('stop requested: finishing the request in flight', 'warn');
    await api.stopScan();
  }

  private note(text: string, tone = '') { this.notes = [...this.notes.slice(-150), { id: this.n++, t: clock(), text, tone }]; }
  private host(h: string) { return this.scanHosts.find((x) => x.host === h); }
  private cell(host: string, check: string, c: CellState) {
    if (!this.checks.includes(check)) this.checks = [...this.checks, check];
    this.matrix = { ...this.matrix, [host]: { ...(this.matrix[host] ?? {}), [check]: c } };
  }

  private onEvent(e: ScanEvent) {
    switch (e.type) {
      case 'started': this.note(`scope check passed for ${e.hosts.length} host(s)`, 'mute'); break;
      case 'skipped': { const h = this.host(e.host); if (h) { h.state = 'skipped'; h.reason = e.reason; } this.note(`skipped ${e.host}: ${e.reason}`, 'warn'); break; }
      case 'host_started': { const h = this.host(e.host); if (h) h.state = 'running'; this.note(`scanning ${e.host}`); break; }
      case 'check_started': this.cell(e.host, e.check, { state: 'running', findings: 0 }); break;
      case 'check_finished': this.cell(e.host, e.check, { state: 'done', findings: e.findings }); this.counters.findings += e.findings; break;
      case 'host_finished': { const h = this.host(e.host); if (h) { h.state = 'done'; h.reachable = e.reachable; h.findings = e.findings; }
        this.note(`${e.host}: ${e.findings} finding(s)${e.reachable ? '' : ' · unreachable'}`, e.reachable ? 'good' : 'bad'); break; }
      case 'nuclei_started': this.note(`nuclei (${e.tier}) through the scope proxy, ${e.targets} target(s)`); break;
      case 'nuclei_finished': this.note(`nuclei ${e.tier}: ${e.findings} finding(s), ${e.requests} requests, ${e.blocked} blocked`, e.completed ? 'good' : 'bad'); break;
      case 'nuclei_skipped': this.note(`nuclei skipped: ${e.reason}`, 'warn'); break;
      case 'saved': this.note(`saved to history as scan #${e.scan_id}`, 'mute'); break;
      case 'finished': this.note(`${e.stopped ? 'stopped' : 'finished'}: ${e.findings} finding(s), ${e.critical} critical, ${e.high} high`, e.stopped ? 'warn' : 'good'); break;
      case 'request': {
        this.counters.requests += 1;
        if (e.outcome.startsWith('BLOCKED')) this.counters.blocked += 1;
        if (e.outcome.startsWith('ERROR')) this.counters.errors += 1;
        this.requests = [...this.requests.slice(-400), { id: this.n++, t: clock(), method: e.method, host: e.host, path: e.path, check: e.check, outcome: e.outcome }];
        break;
      }
      default: break;
    }
  }

  private onDone(d: ScanDone) {
    this.running = false;
    this.endedAt = Date.now();
    this.result = d;
    this.version++;
  }
}

export const app = new AppState();
