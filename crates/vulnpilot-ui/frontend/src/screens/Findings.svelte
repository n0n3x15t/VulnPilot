<script lang="ts">
  import type { SortingState } from '@tanstack/table-core';
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { score, when } from '../lib/format';
  import { noFilter, nextSorting, viewRows, type FindingFilter } from '../lib/table';
  import type { FindingDetail, FindingRow, Sev } from '../lib/types';
  import Cmd from '../components/Cmd.svelte';
  import Pane from '../components/Pane.svelte';
  import Empty from '../components/Empty.svelte';
  import Sev_ from '../components/Sev.svelte';

  let all = $state<FindingRow[]>([]);
  let error = $state<string | null>(null);
  let filter = $state<FindingFilter>({ ...noFilter });
  let sorting = $state<SortingState>([]);
  let detail = $state<FindingDetail | null>(null);
  let search: HTMLInputElement | undefined = $state();

  $effect(() => {
    app.version;
    api.findings().then((v) => { all = v; error = null; }).catch((e) => (error = String(e)));
  });
  $effect(() => {
    const k = app.selectedFinding;
    if (!k) { detail = null; return; }
    api.findingDetail(k).then((d) => (detail = d)).catch(() => (detail = null));
  });
  // The "/" shortcut asks us to focus the search box.
  $effect(() => { window.addEventListener('vp-focus-search', focusSearch); return () => window.removeEventListener('vp-focus-search', focusSearch); });
  function focusSearch() { search?.focus(); }

  const rows = $derived(viewRows(all, filter, sorting));
  const SEVS: Sev[] = ['critical', 'high', 'medium', 'low', 'info'];
  function toggleSev(s: Sev) {
    filter = { ...filter, severities: filter.severities.includes(s) ? filter.severities.filter((x) => x !== s) : [...filter.severities, s] };
  }
  function sortBy(id: string, descFirst = false) { sorting = nextSorting(sorting, id, descFirst); }
  const arrow = (id: string) => (sorting[0]?.id === id ? (sorting[0].desc ? ' ▼' : ' ▲') : '');
  const ariaSort = (id: string) => (sorting[0]?.id === id ? (sorting[0].desc ? 'descending' : 'ascending') : 'none');
</script>

<Cmd text="vulnpilot-cli findings --open" />

{#if error}<Empty text={error} error />{/if}

<div class="chips">
  {#each SEVS as s (s)}
    <button class="chip" class:on={filter.severities.includes(s)} onclick={() => toggleSev(s)} aria-pressed={filter.severities.includes(s)}>{s}</button>
  {/each}
  <button class="chip" class:on={filter.kevOnly} onclick={() => (filter = { ...filter, kevOnly: !filter.kevOnly })} aria-pressed={filter.kevOnly}>KEV only</button>
  <select bind:value={filter.source} aria-label="Source" style="background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:3px 8px">
    <option value="all">hosts + packages</option><option value="host">hosts</option><option value="dependency">packages</option>
  </select>
  <input type="text" placeholder="search ( / )" bind:value={filter.query} bind:this={search} aria-label="Search findings" style="flex:1 1 200px" />
  <span class="hint">{rows.length}/{all.length}</span>
</div>

<div class="split">
  <Pane title="FINDINGS · {rows.length}">
    {#if !rows.length}
      <Empty text={all.length ? 'no findings match these filters' : 'no open findings'} />
    {:else}
      <table class="t">
        <thead>
          <tr>
            <th aria-sort="none">#</th>
            <th aria-sort={ariaSort('score')}><button onclick={() => sortBy('score', true)}>SCORE{arrow('score')}</button></th>
            <th aria-sort={ariaSort('severity')}><button onclick={() => sortBy('severity')}>SEV{arrow('severity')}</button></th>
            <th aria-sort={ariaSort('title')}><button onclick={() => sortBy('title')}>FINDING{arrow('title')}</button></th>
            <th aria-sort={ariaSort('age')}><button onclick={() => sortBy('age', true)}>AGE{arrow('age')}</button></th>
          </tr>
        </thead>
        <tbody>
          {#each rows as r, i (r.key)}
            <tr class="click" class:sel={app.selectedFinding === r.key} onclick={() => (app.selectedFinding = r.key)}>
              <td class="dim">{String(i + 1).padStart(2, '0')}</td>
              <td class="nw">{score(r.score)}</td>
              <td class="nw"><Sev_ sev={r.severity} kev={r.kev} /></td>
              <td>{r.title}<span class="dim" style="display:block;font-size:12px">{r.location}{r.cve ? ` · ${r.cve}` : ''}</span></td>
              <td class="dim num">{r.age_days}d</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </Pane>

  <Pane title={detail ? 'DETAIL' : 'DETAIL · select a finding'} grow="1 1 320px">
    {#if detail}
      {@const d = detail}
      <div style="font-size:16px;font-weight:700;overflow-wrap:anywhere"><Sev_ sev={d.row.severity} kev={d.row.kev} /> {d.row.title}</div>
      <div class="kv"><span class="dim">where</span><span style="overflow-wrap:anywhere;text-align:right">{d.row.location}</span></div>
      <div class="kv"><span class="dim">score</span><span>{score(d.row.score)}{d.row.cve ? ` · ${d.row.cve}` : ''}</span></div>
      <div class="kv"><span class="dim">check</span><span>{d.row.check_id} ({d.row.tier})</span></div>
      <div class="kv"><span class="dim">first seen</span><span>{when(d.row.first_seen)} · {d.row.age_days}d</span></div>
      <div class="hint" style="margin-top:10px">REQUEST</div>
      <div style="overflow-wrap:anywhere">{d.request}</div>
      <div class="hint" style="margin-top:10px">EVIDENCE</div>
      <div style="overflow-wrap:anywhere">{d.note}</div>
      {#if d.snippet}<pre class="snip">{d.snippet}</pre>{/if}
      <div class="hint" style="margin-top:10px">FIX</div>
      <div style="overflow-wrap:anywhere">{d.remediation}</div>
      {#if d.report_scan_id !== null}
        <div style="margin-top:12px"><button class="btn" onclick={() => api.openReport(d.report_scan_id!).then((p) => app.say(`opened ${p}`)).catch((e) => app.say(String(e)))}>open HTML report</button></div>
      {/if}
    {:else}
      <Empty text="evidence, redacted request and the fix appear here." />
    {/if}
  </Pane>
</div>
