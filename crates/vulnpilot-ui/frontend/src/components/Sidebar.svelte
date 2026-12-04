<script lang="ts">
  import { TABS, TAB_LABEL, app, type Tab } from '../lib/app.svelte';
  import Logo from './Logo.svelte';
  let { badges, scopeLine }: { badges: Partial<Record<string, string>>; scopeLine: string } = $props();
  const torTone = $derived(app.tor?.state === 'ready' ? 'good' : app.tor?.state === 'error' ? 'bad' : app.tor?.state === 'connecting' ? 'warn' : '');
  const torText = $derived(!app.tor?.enabled ? 'Tor off' : app.tor.state === 'ready' ? 'Tor connected' : app.tor.state === 'connecting' ? `Tor ${Math.round(app.tor.progress * 100)}%` : 'Tor blocked: no traffic');

  // Group label shown above a tab (keeps the flat 1–0 keyboard order intact).
  const GROUP: Partial<Record<Tab, string>> = { targets: 'Monitor', recon: 'Toolkit' };

  // 16px stroke icons, currentColor. Plain path data rendered with an each-block, so no raw-HTML injection anywhere in the app.
  const ring = (cx: number, cy: number, r: number) => `M${cx - r} ${cy}a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0`;
  const ICON: Record<string, string[]> = {
    overview: ['M3 3h7v7H3zM14 3h7v4h-7zM14 10h7v11h-7zM3 13h7v8H3z'],
    targets: [ring(12, 12, 8), ring(12, 12, 3), 'M12 1v3M12 20v3M1 12h3M20 12h3'],
    scan: ['M22 12A10 10 0 1 1 12 2', 'M12 12l6-3', ring(12, 12, 1.6)],
    findings: ['M10.3 3.3 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.3a2 2 0 0 0-3.4 0z', 'M12 9v4M12 17h.01'],
    stack: ['M12 2 2 7l10 5 10-5-10-5z', 'M2 12l10 5 10-5', 'M2 17l10 5 10-5'],
    packages: ['M21 16V8a2 2 0 0 0-1-1.7l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.7l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z', 'M3.3 7 12 12l8.7-5M12 22V12'],
    kev: ['M13 2 4.1 12.7a1 1 0 0 0 .8 1.6H11l-1 7.7 8.9-10.7a1 1 0 0 0-.8-1.6H12z'],
    history: ['M3 3v5h5', 'M3.05 13A9 9 0 1 0 6 5.3L3 8', 'M12 7v5l4 2'],
    recon: [ring(11, 11, 7), 'M21 21l-4.3-4.3'],
    traffic: ['M7 4 3 8l4 4M3 8h14M17 20l4-4-4-4M21 16H7'],
    tools: ['M14.7 6.3a4 4 0 0 1-5.4 5.4L4 17v3h3l5.3-5.3a4 4 0 0 1 5.4-5.4l-2.6 2.6-1.8-1.8 2.4-2.8z'],
  };
</script>

<nav class="side" aria-label="Main">
  <div class="brand" data-tauri-drag-region><Logo /></div>
  {#each TABS as t, i (t)}
    {#if GROUP[t]}<div class="nlabel">{GROUP[t]}</div>{/if}
    <button class="navlink" class:on={app.tab === t} aria-current={app.tab === t ? 'page' : undefined} onclick={() => app.go(t)} title="{TAB_LABEL[t]} ({i < 9 ? i + 1 : '0'})">
      <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{#each ICON[t] ?? [] as d}<path {d} />{/each}</svg>
      <span class="txt">{TAB_LABEL[t]}</span>
      {#if t === 'scan' && app.running}<span class="badge live">● live</span>{:else if badges[t]}<span class="badge" class:hot={t === 'kev' && badges[t] !== '0'}>{badges[t]}</span>{/if}
    </button>
  {/each}
  <div class="foot">
    <button onclick={() => (app.torOpen = true)} title="Tor mode (o)"><span class="dot {torTone}"></span>{torText}</button>
    <span style="color:var(--dim)">{scopeLine}</span>
    <button onclick={() => (app.themeOpen = true)} title="Theme (t)">Theme · {app.theme}</button>
    <span><kbd>⌘K</kbd> commands</span>
  </div>
</nav>
