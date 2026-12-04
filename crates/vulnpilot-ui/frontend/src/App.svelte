<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from './lib/api';
  import { TABS, THEMES, app, loadTheme, type Tab, type ThemeId } from './lib/app.svelte';
  import Sidebar from './components/Sidebar.svelte';
  import AddSite from './components/AddSite.svelte';
  import ThemePicker from './components/ThemePicker.svelte';
  import TorPanel from './components/TorPanel.svelte';
  import Palette from './components/Palette.svelte';
  import Overview from './screens/Overview.svelte';
  import Targets from './screens/Targets.svelte';
  import Scan from './screens/Scan.svelte';
  import Findings from './screens/Findings.svelte';
  import Stack from './screens/Stack.svelte';
  import Packages from './screens/Packages.svelte';
  import Kev from './screens/Kev.svelte';
  import History from './screens/History.svelte';
  import Recon from './screens/Recon.svelte';
  import Traffic from './screens/Traffic.svelte';
  import Tools from './screens/Tools.svelte';

  let badges = $state<Partial<Record<Tab, string>>>({});
  let scopeLine = $state('');

  onMount(() => {
    app.setTheme(loadTheme());
    app.wire();
    app.refreshTor();
    // browser-build hooks for demos and tests: ?tab=findings&theme=paper
    const q = new URLSearchParams(location.search);
    const th = q.get('theme');
    if (th && THEMES.some((x) => x.id === th)) app.setTheme(th as ThemeId);
    const t = q.get('tab');
    if (t && (TABS as readonly string[]).includes(t)) app.tab = t as Tab;
  });

  $effect(() => {
    app.version;
    api.scopeState().then((s) => (scopeLine = s.error ? 'scope file not loaded' : `${s.host_count} ${s.host_count === 1 ? 'site' : 'sites'} · ${s.rate_limit_per_sec} req/s`)).catch(() => {});
    Promise.all([api.overview(), api.history()]).then(([o, h]) => {
      const nz = (n: number) => (n ? String(n) : '');
      badges = { targets: nz(o.scanned_hosts), findings: nz(o.total_open), kev: nz(o.kev_matches.length), history: h.length ? String(h[0].id) : '' };
    }).catch(() => {});
  });

  function onKey(e: KeyboardEvent) {
    const mod = e.metaKey || e.ctrlKey;
    if (mod && e.key.toLowerCase() === 'k') { e.preventDefault(); app.paletteOpen = !app.paletteOpen; return; }
    if (mod && e.key.toLowerCase() === 'n') { e.preventDefault(); app.addOpen = true; return; }
    if (app.dialogOpen) return;
    const el = e.target as HTMLElement | null;
    // Only text-entry fields swallow shortcuts; a focused checkbox or button must not.
    const typing = !!el && (el.isContentEditable || el.tagName === 'SELECT' || el.tagName === 'TEXTAREA' ||
      (el.tagName === 'INPUT' && !['checkbox', 'radio', 'button', 'submit', 'range'].includes((el as HTMLInputElement).type)));
    if (typing) { if (e.key === 'Escape') el!.blur(); return; }
    if (mod || e.altKey) return;
    const n = e.key === '0' ? 10 : Number(e.key);
    if (n >= 1 && n <= TABS.length) app.go(TABS[n - 1]);
    else if (e.key === 's') app.go('scan');
    else if (e.key === 't') { e.preventDefault(); app.themeOpen = true; }
    else if (e.key === 'o') { e.preventDefault(); app.torOpen = true; }
    else if (e.key === 'n' || e.key === 'a') { e.preventDefault(); app.addOpen = true; }
    else if (e.key === '/') { e.preventDefault(); app.go('findings'); setTimeout(() => window.dispatchEvent(new Event('vp-focus-search')), 30); }
  }
</script>

<svelte:window onkeydown={onKey} />

<div class="shell">
  <Sidebar {badges} {scopeLine} />
  <main class="main">
    {#if app.tab === 'overview'}<Overview />
    {:else if app.tab === 'targets'}<Targets />
    {:else if app.tab === 'scan'}<Scan />
    {:else if app.tab === 'findings'}<Findings />
    {:else if app.tab === 'stack'}<Stack />
    {:else if app.tab === 'packages'}<Packages />
    {:else if app.tab === 'kev'}<Kev />
    {:else if app.tab === 'history'}<History />
    {:else if app.tab === 'recon'}<Recon />
    {:else if app.tab === 'traffic'}<Traffic />
    {:else}<Tools />{/if}
  </main>
</div>

{#if app.addOpen}<AddSite />{/if}
{#if app.themeOpen}<ThemePicker />{/if}
{#if app.torOpen}<TorPanel />{/if}
{#if app.paletteOpen}<Palette />{/if}
{#if app.toast}<div class="toast" role="status">{app.toast}</div>{/if}
