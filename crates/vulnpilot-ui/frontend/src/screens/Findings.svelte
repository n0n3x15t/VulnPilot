<script lang="ts">
  import type { SortingState } from '@tanstack/table-core';
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { pathOf, pct, score, when } from '../lib/format';
  import { buildSites, rankSites } from '../lib/sites';
  import { nextSorting, noFilter, viewRows, type FindingFilter } from '../lib/table';
  import type { FindingDetail, FindingRow, PackagesView, Sev as SevT, TargetRow } from '../lib/types';
  import Sev from '../components/Sev.svelte';

  let all = $state<FindingRow[]>([]);
  let targets = $state<TargetRow[]>([]);
  let packages = $state<PackagesView | null>(null);
  let error = $state<string | null>(null);
  let filter = $state<FindingFilter>({ ...noFilter });
  let sorting = $state<SortingState>([]);
  let detail = $state<FindingDetail | null>(null);
  let group = $state<'none' | 'site'>('none');
  let search: HTMLInputElement | undefined = $state();

  $effect(() => {
    app.version;
    Promise.all([api.findings(), api.targets().catch(() => []), api.packages().catch(() => null)])
      .then(([f, t, p]) => { all = f; targets = t; packages = p; error = null; })
      .catch((e) => (error = String(e)));
  });
  $effect(() => {
    const k = app.selectedFinding;
    if (!k) { detail = null; return; }
    api.findingDetail(k).then((d) => (detail = d)).catch(() => (detail = null));
  });
  $effect(() => {
    const focus = () => search?.focus();
    window.addEventListener('vp-focus-search', focus);
    return () => window.removeEventListener('vp-focus-search', focus);
  });

  const sites = $derived(rankSites(buildSites(targets, all, packages?.projects ?? [])));
  const site = $derived(sites.find((s) => s.id === app.site) ?? null);
  const inSite = $derived(app.site === 'all' ? all : all.filter((r) => r.host === app.site));
  const rows = $derived(viewRows(all, { ...filter, site: app.site }, sorting));
  // keep the selection on something visible
  $effect(() => {
    if (rows.length && !rows.some((r) => r.key === app.selectedFinding)) app.selectedFinding = rows[0].key;
    if (!rows.length) app.selectedFinding = null;
  });

  // Optionally group by site: a header line per site, rows keep their sort order inside it.
  const groups = $derived.by(() => {
    if (group === 'none') return [{ head: null as string | null, rows }];
    const order: string[] = [];
    const by = new Map<string, FindingRow[]>();
    for (const r of rows) { if (!by.has(r.host)) { by.set(r.host, []); order.push(r.host); } by.get(r.host)!.push(r); }
    return order.map((h) => ({ head: h as string | null, rows: by.get(h)! }));
  });

  const SEVS: SevT[] = ['critical', 'high', 'medium', 'low', 'info'];
  const count = (s: SevT) => inSite.filter((r) => r.severity === s).length;
  const kevCount = $derived(inSite.filter((r) => r.kev).length);
  const newCount = $derived(inSite.filter((r) => r.age_days <= 1).length);
  const SEV_CLS: Record<SevT, string> = { critical: 'cc', high: 'chg', medium: 'cm', low: 'cl', info: 't-mute' };
  function toggleSev(s: SevT) { filter = { ...filter, severities: filter.severities.includes(s) ? filter.severities.filter((x) => x !== s) : [...filter.severities, s] }; }
  const sortBy = (id: string, descFirst = false) => (sorting = nextSorting(sorting, id, descFirst));
  const arrow = (id: string) => (sorting[0]?.id === id ? (sorting[0].desc ? ' ▼' : ' ▲') : '');
  const ariaSort = (id: string) => (sorting[0]?.id === id ? (sorting[0].desc ? 'descending' : 'ascending') : 'none');
  function pickSite(id: string) { app.site = id; app.selectedFinding = null; filter = { ...noFilter }; }
  function onTableKey(e: KeyboardEvent) {
    const down = e.key === 'ArrowDown' || e.key === 'j', up = e.key === 'ArrowUp' || e.key === 'k';
    if (!down && !up) return;
    e.preventDefault();
    const i = rows.findIndex((r) => r.key === app.selectedFinding);
    const next = rows[Math.max(0, Math.min(rows.length - 1, i + (down ? 1 : -1)))];
    if (next) { app.selectedFinding = next.key; document.querySelector(`[data-key="${CSS.escape(next.key)}"]`)?.scrollIntoView({ block: 'nearest' }); }
  }
  function exportCsv() {
    const esc = (v: string) => `"${v.replaceAll('"', '""')}"`;
    const csv = ['score,severity,kev,title,location,check,cve,epss,age_days', ...rows.map((r) => [r.score, r.severity, r.kev, esc(r.title), esc(r.location), r.check_id, r.cve ?? '', r.epss ?? '', r.age_days].join(','))].join('\n');
    navigator.clipboard?.writeText(csv).then(() => app.say(`copied ${rows.length} findings as CSV`)).catch(() => app.say('could not copy'));
  }
  const scoreCls = (r: FindingRow) => (r.kev ? 't-bad' : SEV_CLS[r.severity]);
</script>

<div class="fill">
  <div class="top">
    <h1>findings<span class="dim">· {app.site === 'all' ? 'all sites' : site?.name ?? app.site}</span></h1>
    {#if site?.target}
      <span class="chips">
        <span class="tag">{site.target.exposure}</span><span class="tag">{site.target.data_sensitivity} data</span>
        {#if site.target.active_ok}<span class="tag">active ok</span>{/if}
        <span class="tag {site.target.ownership === 'no token yet' ? 'warn' : 'good'}">{site.target.ownership === 'not required' ? 'ownership n/a' : site.target.ownership === 'no token yet' ? 'ownership unproven' : 'ownership token'}</span>
      </span>
    {:else if site?.kind === 'project'}<span class="meta">package project · audited {when(packages?.last_audit_at)}</span>{/if}
    <div class="right">
      <label class="field" style="width:250px"><input type="text" bind:this={search} bind:value={filter.query} placeholder="search title, path, CVE" aria-label="Search findings" /><kbd>/</kbd></label>
      {#if site?.target}
        <button class="btn" onclick={() => app.openSite(site!.id, 'recon')}>recon</button>
        <button class="btn primary" onclick={() => app.start({ hosts: [site!.id], active: false, nuclei: true })} disabled={app.running}>▶ re-scan</button>
      {:else}<button class="btn" onclick={exportCsv} disabled={!rows.length}>copy csv</button>{/if}
    </div>
  </div>

  <!-- Filters: everything that narrows the list lives in one bar, so the table can use the full width. -->
  <div class="fbar" role="group" aria-label="Filters">
    <select class="field sitepick" value={app.site} onchange={(e) => pickSite((e.currentTarget as HTMLSelectElement).value)} aria-label="Site">
      <option value="all">all sites · {all.length}</option>
      {#each sites as s (s.id)}<option value={s.id}>{s.name} · {s.open}</option>{/each}
    </select>
    <span class="sep"></span>
    {#each SEVS as s (s)}
      {#if count(s)}<button class="chip sevchip {SEV_CLS[s]}" class:on={filter.severities.includes(s)} aria-pressed={filter.severities.includes(s)} onclick={() => toggleSev(s)}>{s}<b>{count(s)}</b></button>{/if}
    {/each}
    {#if kevCount}<button class="chip kevchip" class:on={filter.kevOnly} aria-pressed={filter.kevOnly} onclick={() => (filter = { ...filter, kevOnly: !filter.kevOnly })}>exploited<b>{kevCount}</b></button>{/if}
    {#if newCount}<span class="t-acc" style="font-size:11.5px">+{newCount} new in 24h</span>{/if}
    <span class="grow"></span>
    {#if app.site === 'all'}
      <select class="field" bind:value={filter.source} aria-label="Source"><option value="all">sites + packages</option><option value="host">sites</option><option value="dependency">packages</option></select>
    {/if}
    <div class="seg" role="group" aria-label="Grouping">
      <button class:on={group === 'none'} onclick={() => (group = 'none')}>flat</button>
      <button class:on={group === 'site'} onclick={() => (group = 'site')}>by site</button>
    </div>
    <span class="t-mute" style="font-size:11.5px">{rows.length}/{inSite.length}</span>
  </div>

  <div class="scroll tblzone" role="grid" tabindex="0" aria-label="Findings (j/k or arrows move)" onkeydown={onTableKey}>
    <table class="tbl fixed">
      <colgroup><col style="width:58px" /><col style="width:74px" /><col /><col style="width:32%" /><col style="width:170px" /><col style="width:58px" /><col style="width:54px" /></colgroup>
      <thead><tr>
        <th class="num" aria-sort={ariaSort('score')}><button onclick={() => sortBy('score', true)}>score{arrow('score')}</button></th>
        <th aria-sort={ariaSort('severity')}><button onclick={() => sortBy('severity')}>sev{arrow('severity')}</button></th>
        <th aria-sort={ariaSort('title')}><button onclick={() => sortBy('title')}>finding{arrow('title')}</button></th>
        <th>{app.site === 'all' ? 'where' : 'path'}</th>
        <th aria-sort={ariaSort('check')}><button onclick={() => sortBy('check')}>check · cve{arrow('check')}</button></th>
        <th class="num" aria-sort={ariaSort('epss')}><button onclick={() => sortBy('epss', true)}>epss{arrow('epss')}</button></th>
        <th class="num" aria-sort={ariaSort('age')}><button onclick={() => sortBy('age', true)}>age{arrow('age')}</button></th>
      </tr></thead>
      <tbody>
        {#each groups as g (g.head ?? '·')}
          {#if g.head}<tr class="grp"><td colspan="7"><b>{g.head.startsWith('deps:') ? g.head.slice(5) : g.head}</b><span class="t-mute"> · {g.rows.length}</span></td></tr>{/if}
          {#each g.rows as r (r.key)}
            <tr class="click" class:sel={app.selectedFinding === r.key} class:hot={r.kev} data-key={r.key} onclick={() => (app.selectedFinding = r.key)}>
              <td class="num {scoreCls(r)}" style="font-weight:700">{score(r.score)}</td>
              <td><Sev sev={r.severity} kev={r.kev} /></td>
              <td class="k ell" title={r.title}>{r.title}{#if r.age_days <= 1}<span class="t-acc" style="margin-left:7px;font-size:10px;font-weight:700">NEW</span>{/if}</td>
              <td class="ell t-dim" title={r.location}>{app.site === 'all' ? r.location : pathOf(r)}</td>
              <td class="ell t-mute" title="{r.check_id} {r.cve ?? ''}">{r.cve ?? r.check_id}</td>
              <td class="num t-dim">{pct(r.epss)}</td>
              <td class="num t-dim">{r.age_days}d</td>
            </tr>
          {/each}
        {/each}
      </tbody>
    </table>
    {#if !rows.length}<div class="empty">{inSite.length ? 'No finding matches these filters.' : app.site === 'all' ? 'No open findings.' : 'Nothing open on this site.'}</div>{/if}
  </div>

  <!-- Detail docks under the table: three columns read left to right as what / proof / fix. -->
  <section class="dock" aria-label="Finding detail">
    {#if detail}
      {@const d = detail}
      <div class="dcol">
        <div class="dhead"><Sev sev={d.row.severity} kev={d.row.kev} /><span class="tag">{d.row.tier}</span>{#if d.row.age_days <= 1}<span class="tag warn">new</span>{/if}</div>
        <h2 class="dtitle">{d.row.title}</h2>
        <dl class="kv">
          <dt>where</dt><dd>{d.row.location}</dd>
          <dt>score</dt><dd><b>{score(d.row.score)}</b> <span class="t-dim">= {d.score_base} sev × {d.score_context} site × {d.score_exploit} exploit</span></dd>
          {#if d.row.cve}<dt>cve</dt><dd>{d.row.cve}{d.row.epss != null ? ` · epss ${pct(d.row.epss)}` : ''}</dd>{/if}
          <dt>check</dt><dd>{d.row.check_id}</dd>
          <dt>first seen</dt><dd>{when(d.row.first_seen)} · {d.row.age_days}d ago</dd>
        </dl>
      </div>
      <div class="dcol">
        <span class="lbl">request</span><pre class="code">{d.request}</pre>
        <span class="lbl">evidence · secrets redacted</span>
        <div class="prose">{d.note}</div>
        {#if d.snippet}<pre class="code">{d.snippet}</pre>{/if}
      </div>
      <div class="dcol">
        <span class="lbl">how to fix</span>
        <div class="prose">{d.remediation}</div>
        <div class="chips" style="margin-top:auto">
          {#if d.report_scan_id !== null}<button class="btn primary" onclick={() => api.openReport(d.report_scan_id!).then((p) => app.say(`opened ${p}`)).catch((e) => app.say(String(e)))}>open report</button>{/if}
          <button class="btn" onclick={() => navigator.clipboard?.writeText(`${d.row.title}\n${d.row.location}\n${d.remediation}`).then(() => app.say('copied'))}>copy</button>
        </div>
      </div>
    {:else}
      <div class="empty">select a finding: j / k or arrow keys move through the list</div>
    {/if}
  </section>
</div>

{#if error}<div class="toast err" role="alert">✖ {error}</div>{/if}
