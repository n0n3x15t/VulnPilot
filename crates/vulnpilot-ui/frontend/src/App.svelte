<script lang="ts">
  import { onMount } from 'svelte';
  import { api, inTauri } from './lib/api';
  import { TABS, THEMES, app, loadTheme, type Tab } from './lib/app.svelte';
  import Overview from './screens/Overview.svelte';
  import Targets from './screens/Targets.svelte';
  import Scan from './screens/Scan.svelte';
  import Findings from './screens/Findings.svelte';
  import Packages from './screens/Packages.svelte';
  import Kev from './screens/Kev.svelte';
  import History from './screens/History.svelte';
  import Recon from './screens/Recon.svelte';
  import Logo from './components/Logo.svelte';
  import AddSite from './components/AddSite.svelte';
  import ThemePicker from './components/ThemePicker.svelte';
  import TorPanel from './components/TorPanel.svelte';

  // macOS draws the window buttons over the header (titleBarStyle Overlay), so leave room for them
  const overlay = inTauri && /Mac/.test(navigator.userAgent);
  let scopeLine = $state('');
  let kevAlarm = $state(false);

  onMount(() => {
    app.setTheme(loadTheme());
    app.wire();
    app.refreshTor();
    // Test/demo hook for the browser build only: ?tab=findings
    const q = new URLSearchParams(location.search);
    const th = q.get('theme');
    if (th && THEMES.some((x) => x.id === th)) app.setTheme(th as (typeof THEMES)[number]['id']);
    const t = q.get('tab');
    if (t && (TABS as readonly string[]).includes(t)) app.tab = t as Tab;
  });

  $effect(() => {
    app.version;
    api.scopeState().then((s) => (scopeLine = s.error ? 'scope: not loaded' : `scope: ${s.host_count} hosts · ${s.rate_limit_per_sec} req/s · audit log on`)).catch(() => {});
    api.overview().then((o) => (kevAlarm = o.kev_matches.length > 0)).catch(() => {});
  });

  function onKey(e: KeyboardEvent) {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'n') { e.preventDefault(); app.addOpen = true; return; }
    const el = e.target as HTMLElement | null;
    // Only text-entry fields swallow shortcuts. A focused checkbox or button must not (clicking one would otherwise kill them all).
    const typing = !!el && (el.isContentEditable || el.tagName === 'SELECT' || el.tagName === 'TEXTAREA' ||
      (el.tagName === 'INPUT' && !['checkbox', 'radio', 'button', 'submit', 'range'].includes((el as HTMLInputElement).type)));
    if (el && typing) {
      if (e.key === 'Escape') el.blur();
      return;
    }
    if (app.addOpen || app.themeOpen || app.torOpen) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    const n = Number(e.key);
    if (n >= 1 && n <= TABS.length) app.go(TABS[n - 1]);
    else if (e.key === 's') app.go('scan');
    else if (e.key === 't') { e.preventDefault(); app.themeOpen = true; }
    else if (e.key === 'o') { e.preventDefault(); app.torOpen = true; }
    else if (e.key === 'n' || e.key === 'a') { e.preventDefault(); app.addOpen = true; }
    else if (e.key === '/') {
      e.preventDefault();
      app.go('findings');
      setTimeout(() => window.dispatchEvent(new Event('vp-focus-search')), 30);
    }
  }
</script>

<svelte:window onkeydown={onKey} />

<div class="shell">
  <div class="sweep" aria-hidden="true"></div>
  <header class="top" class:overlay={overlay} data-tauri-drag-region>
    <Logo />
    <nav class="tabs" aria-label="Main">
      {#each TABS as t, i (t)}
        <button class="tab" class:on={app.tab === t} aria-current={app.tab === t ? 'page' : undefined} onclick={() => app.go(t)}>
          {#if t === 'kev' && kevAlarm}<span class="r alarm">●</span>{/if}{#if t === 'scan' && app.running}<span class="g alarm">●</span>{/if}{i + 1} {t}
        </button>
      {/each}
    </nav>
    {#if app.tor?.enabled}
      <button class="torbadge {app.tor.state}" onclick={() => (app.torOpen = true)} title={app.tor.message} aria-label="Tor mode: {app.tor.state}">
        <span class="dotp"></span>tor {app.tor.state === 'ready' ? 'on' : app.tor.state === 'connecting' ? `${Math.round(app.tor.progress * 100)}%` : 'blocked'}
      </button>
    {/if}
    <button class="btn addbtn" onclick={() => (app.addOpen = true)} title="Add a site to test (n)">+ add site</button>
    <span class="dim scopeline">{scopeLine}</span>
  </header>

  <main>
    {#if app.tab === 'overview'}<Overview />
    {:else if app.tab === 'targets'}<Targets />
    {:else if app.tab === 'scan'}<Scan />
    {:else if app.tab === 'findings'}<Findings />
    {:else if app.tab === 'packages'}<Packages />
    {:else if app.tab === 'kev'}<Kev />
    {:else if app.tab === 'history'}<History />
    {:else}<Recon />{/if}
  </main>

  {#if app.addOpen}<AddSite />{/if}
  {#if app.themeOpen}<ThemePicker />{/if}
  {#if app.torOpen}<TorPanel />{/if}
  {#if app.toast}<div class="toast" role="status">{app.toast}</div>{/if}
</div>
