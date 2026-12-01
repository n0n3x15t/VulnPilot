<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from './lib/api';
  import { TABS, app, type Tab } from './lib/app.svelte';
  import Overview from './screens/Overview.svelte';
  import Targets from './screens/Targets.svelte';
  import Scan from './screens/Scan.svelte';
  import Findings from './screens/Findings.svelte';
  import Packages from './screens/Packages.svelte';
  import Kev from './screens/Kev.svelte';
  import History from './screens/History.svelte';

  let scopeLine = $state('');
  let kevAlarm = $state(false);

  onMount(() => {
    app.wire();
    // Test/demo hook for the browser build only: ?tab=findings
    const t = new URLSearchParams(location.search).get('tab');
    if (t && (TABS as readonly string[]).includes(t)) app.tab = t as Tab;
  });

  $effect(() => {
    app.version;
    api.scopeState().then((s) => (scopeLine = s.error ? 'scope: not loaded' : `scope: ${s.host_count} hosts · ${s.rate_limit_per_sec} req/s · audit log on`)).catch(() => {});
    api.overview().then((o) => (kevAlarm = o.kev_matches.length > 0)).catch(() => {});
  });

  function onKey(e: KeyboardEvent) {
    const el = e.target as HTMLElement | null;
    if (el && (el.tagName === 'INPUT' || el.tagName === 'SELECT' || el.tagName === 'TEXTAREA')) {
      if (e.key === 'Escape') el.blur();
      return;
    }
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    const n = Number(e.key);
    if (n >= 1 && n <= TABS.length) app.go(TABS[n - 1]);
    else if (e.key === 's') app.go('scan');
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
  <header class="top">
    <span class="g" style="font-weight:800;font-size:15px;letter-spacing:.04em">▲ vulnpilot</span>
    <nav class="tabs" aria-label="Main">
      {#each TABS as t, i (t)}
        <button class="tab" class:on={app.tab === t} aria-current={app.tab === t ? 'page' : undefined} onclick={() => app.go(t)}>
          {#if t === 'kev' && kevAlarm}<span class="r alarm">●</span>{/if}{#if t === 'scan' && app.running}<span class="g alarm">●</span>{/if}{i + 1} {t}
        </button>
      {/each}
    </nav>
    <span class="dim" style="margin-left:auto;font-size:12px">{scopeLine}</span>
  </header>

  <main>
    {#if app.tab === 'overview'}<Overview />
    {:else if app.tab === 'targets'}<Targets />
    {:else if app.tab === 'scan'}<Scan />
    {:else if app.tab === 'findings'}<Findings />
    {:else if app.tab === 'packages'}<Packages />
    {:else if app.tab === 'kev'}<Kev />
    {:else}<History />{/if}
  </main>

  {#if app.toast}<div class="toast" role="status">{app.toast}</div>{/if}
</div>
