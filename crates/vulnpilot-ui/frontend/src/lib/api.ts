// Typed bridge to the Rust commands. In a plain browser (dev server, screenshots) a mock stands in.
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import * as mock from './mock';
import type {
  AddTargetResult, TorSettings, TorStatus, DiffView, FindingDetail, ReconReport, ReconTool, FindingRow, HistoryRow, KevFeed, Overview, OwnershipInfo, PackagesView,
  ScanDone, ScanEvent, ScanOptions, ScopeState, TargetRow,
  TrafficEntry, TrafficEntrySummary, TrafficSaved, TrafficSettings as TrafficSettingsT, TrafficStatus,
  ToolInfo, ToolOutcome, LocalToolInfo, IntelReport, IntelSource, StackView, CrawlOutcome } from './types';

export const inTauri = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

const later = <T>(v: T, ms = 120) => new Promise<T>((r) => setTimeout(() => r(v), ms));

let cancelMock: (() => void) | null = null;
let mockEmit: ((e: ScanEvent) => void) | null = null;
let mockDone: ((d: ScanDone) => void) | null = null;

export const api = {
  scopeState: (): Promise<ScopeState> => (inTauri ? invoke('scope_state') : later(mock.SCOPE)),
  setScopePath: (path: string): Promise<ScopeState> => (inTauri ? invoke('set_scope_path', { path }) : later(mock.SCOPE)),
  overview: (): Promise<Overview> => (inTauri ? invoke('get_overview') : later(mock.OVERVIEW)),
  targets: (): Promise<TargetRow[]> => (inTauri ? invoke('get_targets') : later([...mock.TARGETS])),
  findings: (): Promise<FindingRow[]> => (inTauri ? invoke('get_findings') : later([...mock.FINDINGS])),
  findingDetail: (key: string): Promise<FindingDetail | null> => (inTauri ? invoke('get_finding_detail', { key }) : later(mock.detail(key))),
  packages: (): Promise<PackagesView> => (inTauri ? invoke('get_packages') : later(mock.PACKAGES)),
  kevFeed: (): Promise<KevFeed> => (inTauri ? invoke('get_kev_feed') : later(mock.KEV)),
  history: (): Promise<HistoryRow[]> => (inTauri ? invoke('get_history') : later([...mock.HISTORY])),
  scanDiff: (scanId: number): Promise<DiffView> => (inTauri ? invoke('get_scan_diff', { scanId }) : later({ ...mock.DIFF, scan_id: scanId })),
  openReport: (scanId: number): Promise<string> => (inTauri ? invoke('open_report', { scanId }) : later(`(mock) report for scan #${scanId}`)),
  kevSync: (): Promise<string> => (inTauri ? invoke('kev_sync') : later('(mock) catalog is up to date', 600)),
  runAudit: (pathsIn: string[]): Promise<string> => (inTauri ? invoke('run_audit', { pathsIn }) : later(`(mock) audited ${pathsIn.length} project(s)`, 600)),
  ownershipInfo: (host: string): Promise<OwnershipInfo> => (inTauri ? invoke('get_ownership_info', { host }) : later({ ...mock.OWNERSHIP, hostname: host })),
  checkOwnership: (host: string): Promise<string> => (inTauri ? invoke('check_ownership_cmd', { host }) : later(`(mock) no record found yet for ${host}`, 500)),
  addTarget: (url: string, activeOk: boolean): Promise<AddTargetResult> => (inTauri ? invoke('add_target', { url, activeOk }) : new Promise((res, rej) => setTimeout(() => { try { res(mock.mockAddTarget(url, activeOk)); } catch (e) { rej(e instanceof Error ? e.message : String(e)); } }, 150))),
  torStatus: (): Promise<TorStatus> => (inTauri ? invoke('tor_status') : later(mock.mockTorStatus(), 20)),
  torSet: (enabled: boolean, mode: 'embedded' | 'external', socks: string | null): Promise<TorStatus> => (inTauri ? invoke('tor_set', { enabled, mode, socks }) : later(mock.mockTorSet(enabled, mode, socks), 60)),
  torSettings: (): Promise<TorSettings> => (inTauri ? invoke('get_tor_settings') : later({ enabled: false, mode: 'embedded' as const, socks: null }, 10)),
  trafficStatus: (): Promise<TrafficStatus> => (inTauri ? invoke('traffic_status') : later(mock.traffic.status(), 30)),
  trafficCreateCa: (): Promise<TrafficStatus> => (inTauri ? invoke('traffic_create_ca') : later(mock.traffic.createCa(), 200)),
  trafficTrustCa: (): Promise<TrafficStatus> => (inTauri ? invoke('traffic_trust_ca') : later(mock.traffic.trust(), 400)),
  trafficRemoveAll: (): Promise<TrafficStatus> => (inTauri ? invoke('traffic_remove_all') : later(mock.traffic.removeAll(), 200)),
  trafficStart: (): Promise<string> => (inTauri ? invoke('traffic_start') : later(mock.traffic.start(), 100)),
  trafficStop: (): Promise<TrafficSaved | null> => (inTauri ? invoke('traffic_stop') : later(mock.traffic.stop(), 100)),
  trafficSave: (): Promise<TrafficSaved | null> => (inTauri ? invoke('traffic_save') : later(mock.traffic.save(), 100)),
  trafficList: (after: number, limit = 2000): Promise<TrafficEntrySummary[]> => (inTauri ? invoke('traffic_list', { after, limit }) : later(mock.traffic.list(after), 20)),
  trafficEntry: (id: number): Promise<TrafficEntry | null> => (inTauri ? invoke('traffic_entry', { id }) : later(mock.traffic.entry(id), 20)),
  trafficReplay: (id: number): Promise<[number, number]> => (inTauri ? invoke('traffic_replay', { id }) : new Promise((res, rej) => setTimeout(() => { try { res(mock.traffic.replay(id)); } catch (e) { rej(e instanceof Error ? e.message : String(e)); } }, 300))),
  trafficClear: (): Promise<void> => (inTauri ? invoke('traffic_clear') : later(mock.traffic.clear(), 50)),
  trafficSetSettings: (settings: TrafficSettingsT): Promise<TrafficSettingsT> => (inTauri ? invoke('traffic_set_settings', { settings }) : later(mock.traffic.setSettings(settings), 50)),
  runRecon: (host: string, tools: ReconTool[]): Promise<ReconReport> => (inTauri ? invoke('run_recon', { host, tools }) : later(mock.mockRecon(host, tools), 700)),
  toolsList: (): Promise<ToolInfo[]> => (inTauri ? invoke('tools_list') : later(mock.toolsList(), 60)),
  toolsRun: (host: string, tool: string, active: boolean): Promise<ToolOutcome> => (inTauri ? invoke('tools_run', { host, tool, active }) : new Promise((res, rej) => setTimeout(() => { try { res(mock.toolsRun(host, tool, active)); } catch (e) { rej(e instanceof Error ? e.message : String(e)); } }, 900))),
  toolsLocalList: (): Promise<LocalToolInfo[]> => (inTauri ? invoke('tools_local_list') : later(mock.toolsLocalList(), 60)),
  toolsRunLocal: (tool: string, folder: string): Promise<ToolOutcome> => (inTauri ? invoke('tools_run_local', { tool, folder }) : new Promise((res, rej) => setTimeout(() => { try { res(mock.toolsRunLocal(tool, folder)); } catch (e) { rej(e instanceof Error ? e.message : String(e)); } }, 700))),
  openArtifact: (path: string): Promise<void> => (inTauri ? invoke('open_artifact', { path }) : later(undefined, 10)),
  intelRun: (host: string, sources: IntelSource[]): Promise<IntelReport> => (inTauri ? invoke('intel_run', { host, sources }) : later(mock.mockIntel(host, sources), 900)),
  runCrawl: (host: string, maxPages: number): Promise<CrawlOutcome> => (inTauri ? invoke('run_crawl', { host, maxPages }) : later(mock.mockCrawl(host), 900)),
  stackLatest: (): Promise<StackView> => (inTauri ? invoke('stack_latest') : later(mock.mockStack(), 60)),
  stackSbomExport: (): Promise<string> => (inTauri ? invoke('stack_sbom_export') : later('Stack SBOM written to ~/.config/vulnpilot/reports/websites.stack.cdx.json (31 components)', 300)),
  sbomExport: (folder: string): Promise<string> => (inTauri ? invoke('sbom_export', { folder }) : later(`SBOM written to ~/.config/vulnpilot/reports/${folder.split('/').filter(Boolean).pop() ?? 'project'}.cdx.json (130 components)`, 300)),
  scanRunning: (): Promise<boolean> => (inTauri ? invoke('scan_running') : later(cancelMock !== null, 10)),

  startScan(opts: ScanOptions): Promise<void> {
    if (inTauri) return invoke('start_scan', { opts });
    cancelMock = mock.simulateScan(opts, (e) => mockEmit?.(e), (d) => { cancelMock = null; mockDone?.(d); });
    return Promise.resolve();
  },
  async stopScan(): Promise<boolean> {
    if (inTauri) return invoke('stop_scan');
    const c = cancelMock;
    cancelMock = null;
    c?.();
    return c !== null;
  },

  async onScanEvent(cb: (e: ScanEvent) => void): Promise<() => void> {
    if (inTauri) return listen<ScanEvent>('scan-event', (ev) => cb(ev.payload));
    mockEmit = cb;
    return () => { mockEmit = null; };
  },
  async onScanDone(cb: (d: ScanDone) => void): Promise<() => void> {
    if (inTauri) return listen<ScanDone>('scan-done', (ev) => cb(ev.payload));
    mockDone = cb;
    return () => { mockDone = null; };
  },
};
