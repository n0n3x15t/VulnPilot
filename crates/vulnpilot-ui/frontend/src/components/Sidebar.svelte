<script lang="ts">
  import { TABS, TAB_LABEL, app } from '../lib/app.svelte';
  import Logo from './Logo.svelte';
  let { badges, scopeLine }: { badges: Partial<Record<string, string>>; scopeLine: string } = $props();
  const torTone = $derived(app.tor?.state === 'ready' ? 'good' : app.tor?.state === 'error' ? 'bad' : app.tor?.state === 'connecting' ? 'warn' : '');
  const torText = $derived(!app.tor?.enabled ? 'Tor off' : app.tor.state === 'ready' ? 'Tor connected' : app.tor.state === 'connecting' ? `Tor ${Math.round(app.tor.progress * 100)}%` : 'Tor blocked: no traffic');
</script>

<nav class="side" aria-label="Main">
  <div class="brand" data-tauri-drag-region><Logo /></div>
  {#each TABS as t, i (t)}
    <button class="navlink" class:on={app.tab === t} aria-current={app.tab === t ? 'page' : undefined} onclick={() => app.go(t)} title="{TAB_LABEL[t]} ({i + 1})">
      <span>{TAB_LABEL[t]}</span>
      {#if t === 'scan' && app.running}<span class="badge hot">● live</span>{:else}<span class="badge" class:hot={t === 'kev' && !!badges[t] && badges[t] !== '0'}>{badges[t] ?? ''}</span>{/if}
    </button>
  {/each}
  <div class="foot">
    <button onclick={() => (app.torOpen = true)} title="Tor mode (o)"><span style="display:flex;align-items:center;gap:6px"><span class="dot {torTone}"></span>{torText}</span></button>
    <span>{scopeLine}</span>
    <button onclick={() => (app.themeOpen = true)} title="Theme (t)">Theme · {app.theme}</button>
    <span><kbd>⌘K</kbd> commands</span>
  </div>
</nav>
