<script lang="ts">
  // The one site picker: a pill per website with its open-finding count. Findings, Stack, Recon and Tools all
  // follow it, so choosing a site once scopes every screen until you switch back to "all sites".
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { buildSites, type Site } from '../lib/sites';

  let { allowAll = true, projects = false }: { allowAll?: boolean; projects?: boolean } = $props();
  let sites = $state<Site[]>([]);
  let total = $state(0);

  $effect(() => {
    app.version;
    Promise.all([api.targets().catch(() => []), api.findings().catch(() => []), projects ? api.packages().catch(() => null) : Promise.resolve(null)])
      .then(([t, f, p]) => {
        const built = buildSites(t, f, p?.projects ?? []);
        sites = projects ? built : built.filter((s) => s.kind === 'website');
        total = f.length;
      });
  });

  const current = $derived(allowAll || app.site !== 'all' ? app.site : sites[0]?.id ?? 'all');
  const tone = (s: Site) => (s.kev || s.critical || s.high ? 't-bad' : s.medium ? 't-warn' : s.open ? 't-dim' : 't-good');
  function pick(id: string) { app.site = id; app.selectedFinding = null; }
</script>

<div class="fbar scopebar" role="group" aria-label="Site scope">
  <span class="lbl">site</span>
  {#if allowAll}<button class="chip" class:on={current === 'all'} aria-pressed={current === 'all'} onclick={() => pick('all')}>all sites<b>{total}</b></button>{/if}
  {#each sites as s (s.id)}
    <button class="chip" class:on={current === s.id} aria-pressed={current === s.id} onclick={() => pick(s.id)} title={s.kind === 'project' ? 'package project' : s.name}>
      {s.name}<b class={tone(s)}>{s.open}</b>
    </button>
  {/each}
</div>
