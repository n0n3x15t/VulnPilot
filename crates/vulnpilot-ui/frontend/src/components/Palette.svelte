<script lang="ts">
  // ⌘K / Ctrl+K: jump to any screen or website, or run an action, by typing.
  import { api } from '../lib/api';
  import { TABS, TAB_LABEL, app } from '../lib/app.svelte';
  import type { TargetRow } from '../lib/types';
  import Dialog from './Dialog.svelte';

  interface Cmd { label: string; hint: string; run: () => void }
  let q = $state('');
  let index = $state(0);
  let targets = $state<TargetRow[]>([]);
  $effect(() => { api.targets().then((t) => (targets = t)).catch(() => {}); });

  const close = () => (app.paletteOpen = false);
  const commands = $derived<Cmd[]>([
    ...TABS.map((t, i) => ({ label: `Go to ${TAB_LABEL[t]}`, hint: String(i + 1), run: () => app.go(t) })),
    { label: 'Add a website', hint: 'n', run: () => (app.addOpen = true) },
    { label: 'Scan every website', hint: '', run: () => app.start({ hosts: targets.map((t) => t.host), active: false, nuclei: true }) },
    { label: 'Change theme', hint: 't', run: () => (app.themeOpen = true) },
    { label: 'Tor mode', hint: 'o', run: () => (app.torOpen = true) },
    { label: 'Sync the CISA KEV catalog', hint: '', run: () => { app.go('kev'); api.kevSync().then((m) => { app.say(m); app.version++; }).catch((e) => app.say(String(e))); } },
    ...targets.flatMap((t) => [
      { label: `Findings · ${t.host}`, hint: 'site', run: () => app.openSite(t.host, 'findings') },
      { label: `Recon · ${t.host}`, hint: 'site', run: () => app.openSite(t.host, 'recon') },
      { label: `Scan · ${t.host}`, hint: 'site', run: () => app.start({ hosts: [t.host], active: false, nuclei: true }) },
    ]),
  ]);
  const shown = $derived(commands.filter((c) => c.label.toLowerCase().includes(q.trim().toLowerCase())).slice(0, 12));
  $effect(() => { q; index = 0; });

  function exec(c: Cmd | undefined) { if (!c) return; close(); c.run(); }
  function onKey(e: KeyboardEvent) {
    if (e.key === 'ArrowDown') { e.preventDefault(); index = Math.min(shown.length - 1, index + 1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); index = Math.max(0, index - 1); }
    else if (e.key === 'Enter') { e.preventDefault(); exec(shown[index]); }
  }
</script>

<Dialog title="Go to or run" onclose={close} wide>
  <span class="field"><input type="text" data-autofocus bind:value={q} onkeydown={onKey} placeholder="Type a screen, website or action" aria-label="Command" spellcheck="false" /></span>
  <div role="listbox" aria-label="Results" style="display:flex;flex-direction:column;gap:4px">
    {#each shown as c, i (c.label)}
      <button role="option" aria-selected={i === index} class="opt" class:on={i === index} style="min-height:36px" onmouseenter={() => (index = i)} onclick={() => exec(c)}>
        <span style="flex:1">{c.label}</span>{#if c.hint}<kbd>{c.hint}</kbd>{/if}
      </button>
    {/each}
    {#if !shown.length}<div class="empty">nothing matches</div>{/if}
  </div>
</Dialog>
