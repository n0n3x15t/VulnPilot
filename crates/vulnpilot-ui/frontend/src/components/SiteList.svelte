<script lang="ts">
  // Left-hand list of websites and package projects. Picking one scopes the screen to it.
  import type { Site } from '../lib/sites';
  let { sites, selected, onpick, allLabel = 'All websites', showAll = true, sub }: {
    sites: Site[]; selected: string; onpick: (id: string) => void; allLabel?: string; showAll?: boolean; sub?: (s: Site) => string;
  } = $props();
  let filter = $state('');
  const shown = $derived(sites.filter((s) => s.name.toLowerCase().includes(filter.trim().toLowerCase())));
  const total = $derived(sites.reduce((a, s) => a + s.open, 0));
  const line = (s: Site) => sub ? sub(s) : s.kind === 'project' ? (s.open ? `package project · ${s.kev ? `${s.kev} exploited` : `${s.open} open`}` : 'package project · clean') :
    !s.target ? 'not in scope any more' : s.target.last_scan_at == null ? 'never scanned' : s.kev ? `${s.kev} exploited (KEV)` : s.critical ? `${s.critical} critical` : s.high ? `${s.high} high` : s.open ? `${s.open} open` : 'clean';
</script>

<div class="field" style="margin:10px 12px">
  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
  <input type="text" placeholder="Filter websites" aria-label="Filter websites" bind:value={filter} />
</div>
<div class="list" role="listbox" aria-label="Websites">
  {#if showAll}
    <button class="item" class:on={selected === 'all'} role="option" aria-selected={selected === 'all'} onclick={() => onpick('all')}>
      <span class="row"><span class="name" style="font-weight:600">{allLabel}</span><span class="mono t-dim">{total}</span></span>
      <span class="t-mute" style="font-size:11px">every site and project together</span>
    </button>
  {/if}
  {#each shown as s (s.id)}
    <button class="item" class:on={selected === s.id} role="option" aria-selected={selected === s.id} onclick={() => onpick(s.id)}>
      <span class="row"><span class="name mono">{s.name}</span><span class="mono t-dim">{s.open || '–'}</span></span>
      <span class="sevbar" aria-hidden="true"><span class="c" style="width:{s.bar.c}"></span><span class="h" style="width:{s.bar.h}"></span><span class="m" style="width:{s.bar.m}"></span><span class="l" style="width:{s.bar.l}"></span></span>
      <span style="font-size:11px" class={s.kev ? 't-bad' : 't-mute'}>{line(s)}</span>
    </button>
  {/each}
  {#if !shown.length}<div class="empty">no website matches</div>{/if}
</div>
