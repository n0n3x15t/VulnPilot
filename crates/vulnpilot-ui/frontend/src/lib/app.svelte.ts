// Shared UI state: the current tab, a cross-screen "open this finding", and the scan in progress
// (kept here so switching tabs never loses a running scan's progress).
import { api, inTauri } from './api';
import { getCurrentWindow } from '@tauri-apps/api/window';
import type { ScanDone, ScanEvent, ScanOptions, TorStatus } from './types';

export const TABS = ['overview', 'targets', 'scan', 'findings', 'packages', 'kev', 'history', 'recon'] as const;
export type Tab = (typeof TABS)[number];

export const THEMES = [
  { id: 'terminal', label: 'terminal', note: 'green on black (dark)', dot: '#6BFFB0' , bg: '#050806' },
  { id: 'amber', label: 'amber', note: 'amber CRT (dark)', dot: '#FFB454' , bg: '#0A0703' },
  { id: 'midnight', label: 'midnight', note: 'blue on navy (dark)', dot: '#8AB4FF' , bg: '#060914' },
  { id: 'paper', label: 'paper', note: 'ink on cream (light)', dot: '#0B7A4B' , bg: '#F6F3EA' },
] as const;
export type ThemeId = (typeof THEMES)[number]['id'];

/** The window frame (traffic lights, title text) follows the OS light/dark setting unless told otherwise. */
export function applyWindowAppearance(t: ThemeId) {
  if (!inTauri) return;
  const w = getCurrentWindow();
  w.setTheme(t === 'paper' ? 'light' : 'dark').catch(() => { /* cosmetic only */ });
  // the native window behind the page (visible around the scrollbar) must match the theme too
  const bg = THEMES.find((x) => x.id === t)?.bg;
  if (bg) w.setBackgroundColor(bg).catch(() => { /* cosmetic only */ });
}

export function loadTheme(): ThemeId {
  try {
    const v = localStorage.getItem('vulnpilot.theme');
    if (v && THEMES.some((t) => t.id === v)) return v as ThemeId;
  } catch { /* storage can be unavailable: fall through to the default */ }
  return 'terminal';
}

export interface HostProgress { host: string; state: 'waiting' | 'running' | 'done' | 'skipped'; checks: number; findings: number; reachable: boolean | null }
export interface LogLine { id: number; text: string; cls: string }

class AppState {
  tab = $state<Tab>('overview');
  theme = $state<ThemeId>('terminal');
  selectedFinding = $state<string | null>(null);
  toast = $state<string | null>(null);
  addOpen = $state(false);
  themeOpen = $state(false);
  torOpen = $state(false);
  tor = $state<TorStatus | null>(null);
  private torTimer: number | undefined;

  /** Refresh Tor status; keeps polling while Tor is connecting. */
  async refreshTor() {
    try { this.tor = await api.torStatus(); } catch { /* status is informational */ }
    clearTimeout(this.torTimer);
    if (this.tor?.state === 'connecting') this.torTimer = window.setTimeout(() => this.refreshTor(), 700);
  }
  reconHost = $state<string | null>(null);
  version = $state(0); // bumped whenever stored data may have changed, so screens reload

  running = $state(false);
  hosts = $state<HostProgress[]>([]);
  log = $state<LogLine[]>([]);
  result = $state<ScanDone | null>(null);
  nucleiNote = $state<string | null>(null);
  private n = 0;
  private wired = false;

  go(t: Tab) { this.tab = t; }
  setTheme(t: ThemeId) {
    this.theme = t;
    document.documentElement.dataset.theme = t;
    applyWindowAppearance(t);
    try { localStorage.setItem('vulnpilot.theme', t); } catch { /* not persisted; still applied */ }
  }
  nextTheme() { this.setTheme(THEMES[(THEMES.findIndex((x) => x.id === this.theme) + 1) % THEMES.length].id); }
  openFinding(key: string) { this.selectedFinding = key; this.tab = 'findings'; }
  say(msg: string) {
    this.toast = msg;
    setTimeout(() => { if (this.toast === msg) this.toast = null; }, 5000);
  }
  private push(text: string, cls = '') { this.log = [...this.log.slice(-200), { id: this.n++, text, cls }]; }
  private host(h: string) { return this.hosts.find((x) => x.host === h); }

  async wire() {
    if (this.wired) return;
    this.wired = true;
    await api.onScanEvent((e) => this.onEvent(e));
    await api.onScanDone((d) => this.onDone(d));
    this.running = await api.scanRunning();
  }

  async start(opts: ScanOptions) {
    this.hosts = opts.hosts.map((host) => ({ host, state: 'waiting', checks: 0, findings: 0, reachable: null }));
    this.log = [];
    this.result = null;
    this.nucleiNote = null;
    this.running = true;
    this.push(`$ vulnpilot-cli scan ${opts.hosts.length} host(s)${opts.active ? ' --active' : ''}${opts.nuclei ? '' : ' --no-nuclei'}`, 'g');
    try {
      await api.startScan(opts);
    } catch (e) {
      this.running = false;
      this.result = { error: String(e) };
    }
  }

  async stop() {
    this.push('stop requested: finishing the in-flight request and halting', 'a');
    await api.stopScan();
  }

  private onEvent(e: ScanEvent) {
    switch (e.type) {
      case 'started': this.push(`scope check passed for ${e.hosts.length} host(s)`, 'dim'); break;
      case 'skipped': { const h = this.host(e.host); if (h) h.state = 'skipped'; this.push(`skipped ${e.host}: ${e.reason}`, 'a'); break; }
      case 'host_started': { const h = this.host(e.host); if (h) h.state = 'running'; this.push(`› scanning ${e.host}`); break; }
      case 'check_finished': { const h = this.host(e.host); if (h) { h.checks += 1; h.findings += e.findings; } break; }
      case 'host_finished': { const h = this.host(e.host); if (h) { h.state = 'done'; h.reachable = e.reachable; h.findings = e.findings; }
        this.push(`${e.reachable ? '✓' : '✖'} ${e.host}: ${e.findings} finding(s)${e.reachable ? '' : ' (unreachable)'}`, e.reachable ? 'ok' : 'r'); break; }
      case 'nuclei_started': this.push(`› nuclei (${e.tier}) via scope proxy, ${e.targets} target(s)`); break;
      case 'nuclei_finished': this.push(`${e.completed ? '✓' : '✖'} nuclei ${e.tier}: ${e.findings} finding(s), ${e.requests} requests, ${e.blocked} blocked`, e.completed ? 'ok' : 'r'); break;
      case 'nuclei_skipped': this.nucleiNote = e.reason; this.push(`nuclei skipped: ${e.reason}`, 'a'); break;
      case 'saved': this.push(`saved to history as scan #${e.scan_id}`, 'dim'); break;
      case 'finished': this.push(`${e.stopped ? 'stopped' : 'done'}: ${e.findings} finding(s), ${e.critical} critical, ${e.high} high`, e.stopped ? 'a' : 'g'); break;
      default: break;
    }
  }

  private onDone(d: ScanDone) {
    this.running = false;
    this.result = d;
    this.version++;
  }
}

export const app = new AppState();
