<script lang="ts">
  import type { SortingState } from '@tanstack/table-core';
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { pathOf, pct, score, when } from '../lib/format';
  import { buildSites, rankSites } from '../lib/sites';
  import { nextSorting, noFilter, viewRows, type FindingFilter } from '../lib/table';
  import type { FindingDetail, FindingRow, PackagesView, Sev as SevT, TargetRow } from '../lib/types';
  import Sev from '../components/Sev.svelte';
  import SiteList from '../components/SiteList.svelte';

  let all = $state<FindingRow[]>([]);
  let targets = $state<TargetRow[]>([]);
  let packages = $state<PackagesView | null>(null);
  let error = $state<string | null>(null);
  let filter = $state<FindingFilter>({ ...noFilter });
  let sorting = $state<SortingState>([]);
  let detail = $state<FindingDetail | null>(null);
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

  const SEVS: SevT[] = ['critical', 'high', 'medium', 'low', 'info'];
  const count = (s: SevT) => inSite.filter((r) => r.severity === s).length;
  const kevCount = $derived(inSite.filter((r) => r.kev).length);
  const newCount = $derived(inSite.filter((r) => r.age_days <= 1).length);
  function toggleSev(s: SevT) { filter = { ...filter, severities: filter.severities.includes(s) ? filter.severities.filter((x) => x !== s) : [...filter.severities, s] }; }
  const sortBy = (id: string, descFirst = false) => (sorting = nextSorting(sorting, id, descFirst));
  const arrow = (id: string) => (sorting[0]?.id === id ? (sorting[0].desc ? ' ▼' : ' ▲') : '');
  const ariaSort = (id: string) => (sorting[0]?.id === id ? (sorting[0].desc ? 'descending' : 'ascending') : 'none');
  function pick(id: string) { app.site = id; app.selectedFinding = null; filter = { ...noFilter }; }
  function onTableKey(e: KeyboardEvent) {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    const i = rows.findIndex((r) => r.key === app.selectedFinding);
    const next = rows[Math.max(0, Math.min(rows.length - 1, i + (e.key === 'ArrowDown' ? 1 : -1)))];
    if (next) app.selectedFinding = next.key;
  }
  function exportCsv() {
    const esc = (v: string) => `"${v.replaceAll('"', '""')}"`;
    const csv = ['score,severity,kev,title,location,check,cve,epss,age_days', ...rows.map((r) => [r.score, r.severity, r.kev, esc(r.title), esc(r.location), r.check_id, r.cve ?? '', r.epss ?? '', r.age_days].join(','))].join('\n');
    navigator.clipboard?.writeText(csv).then(() => app.say(`copied ${rows.length} findings as CSV`)).catch(() => app.say('could not copy'));
  }
</script>

<div class="split" style="flex:1">
  <aside class="pane rail" aria-label="Websites">
    <div class="ph" style="background:var(--panel);min-height:52px"><h2>Websites</h2><span class="hint">{sites.length}</span></div>
    <SiteList {sites} selected={app.site} onpick={pick} />
  </aside>

  <div class="pane grow" style="flex:999 1 640px">
    <div class="top">
      <h1 class:mono={app.site !== 'all'}>{app.site === 'all' ? 'All findings' : site?.name ?? app.site}</h1>
      {#if site?.target}
        <a class="meta" href="{site.target.scheme}://{site.target.host}" target="_blank" rel="noreferrer noopener">{site.target.scheme}://{site.target.host} ↗</a>
        <span class="chips">
          <span class="tag">{site.target.exposure}</span><span class="tag">{site.target.data_sensitivity} data</span>
          {#if site.target.active_ok}<span class="tag">active checks allowed</span>{/if}
          <span class="tag {site.target.ownership === 'no token yet' ? 'warn' : 'good'}">{site.target.ownership === 'not required' ? 'ownership not required' : site.target.ownership === 'no token yet' ? 'ownership not proven' : 'ownership token issued'}</span>
        </span>
      {:else if site?.kind === 'project'}<span class="meta">package project · audited {when(packages?.last_audit_at)}</span>{/if}
      <div class="right">
        <label class="field" style="width:260px"><input type="text" bind:this={search} bind:value={filter.query} placeholder="Search title, path, CVE" aria-label="Search findings" /><kbd>/</kbd></label>
        {#if site?.target}
          <button class="btn" onclick={() => app.openSite(site!.id, 'recon')}>Recon</button>
          <button class="btn primary" onclick={() => app.start({ hosts: [site!.id], active: false, nuclei: true })} disabled={app.running}>Re-scan this site</button>
        {:else}
          <button class="btn" onclick={exportCsv} disabled={!rows.length}>Copy CSV</button>
        {/if}
      </div>
    </div>

    <div class="stats">
      <div class="stat"><div class="k">Open</div><div class="v">{inSite.length}</div></div>
      <div class="stat"><div class="k">Exploited</div><div class="v" class:t-bad={kevCount > 0}>{kevCount}</div></div>
      <div class="stat"><div class="k">Critical</div><div class="v" class:t-bad={count('critical') > 0}>{count('critical')}</div></div>
      <div class="stat"><div class="k">High</div><div class="v" class:t-acc={count('high') > 0}>{count('high')}</div></div>
      <div class="stat"><div class="k">Medium</div><div class="v" class:t-warn={count('medium') > 0}>{count('medium')}</div></div>
      <div class="stat"><div class="k">New</div><div class="v">{newCount}</div><div class="s">last 24 hours</div></div>
    </div>

    <div class="split">
      <section class="pane grow" aria-label="Findings">
        <div class="chips" role="group" aria-label="Filter" style="padding:10px 16px;border-bottom:1px solid var(--line)">
          {#each SEVS as s (s)}
            {#if count(s)}<button class="chip" class:on={filter.severities.includes(s)} aria-pressed={filter.severities.includes(s)} onclick={() => toggleSev(s)}>{s} {count(s)}</button>{/if}
          {/each}
          {#if kevCount}<button class="chip" class:on={filter.kevOnly} aria-pressed={filter.kevOnly} onclick={() => (filter = { ...filter, kevOnly: !filter.kevOnly })}>exploited only</button>{/if}
          {#if app.site === 'all'}
            <select class="field" style="min-height:28px" bind:value={filter.source} aria-label="Source"><option value="all">websites + packages</option><option value="host">websites</option><option value="dependency">packages</option></select>
          {/if}
          <span class="t-mute" style="margin-left:auto;font-size:12px">{rows.length} of {inSite.length}</span>
        </div>
        <div class="scroll" role="grid" tabindex="0" aria-label="Findings table (arrow keys move)" onkeydown={onTableKey}>
          <table class="tbl">
            <thead><tr>
              <th aria-sort={ariaSort('score')}><button onclick={() => sortBy('score', true)}>Score{arrow('score')}</button></th>
              <th aria-sort={ariaSort('severity')}><button onclick={() => sortBy('severity')}>Sev{arrow('severity')}</button></th>
              <th aria-sort={ariaSort('title')}><button onclick={() => sortBy('title')}>Finding{arrow('title')}</button></th>
              <th>{app.site === 'all' ? 'Where' : 'Path'}</th>
              <th aria-sort={ariaSort('check')}><button onclick={() => sortBy('check')}>Check{arrow('check')}</button></th>
              <th aria-sort={ariaSort('epss')}><button onclick={() => sortBy('epss', true)}>EPSS{arrow('epss')}</button></th>
              <th class="num" aria-sort={ariaSort('age')}><button onclick={() => sortBy('age', true)}>Age{arrow('age')}</button></th>
            </tr></thead>
            <tbody>
              {#each rows as r (r.key)}
                <tr class="click" class:sel={app.selectedFinding === r.key} onclick={() => (app.selectedFinding = r.key)}>
                  <td class="mono nw">{score(r.score)}</td>
                  <td><Sev sev={r.severity} kev={r.kev} /></td>
                  <td>{r.title}{#if r.age_days <= 1}<span class="t-acc" style="margin-left:6px;font-size:11px">new</span>{/if}{#if r.cve}<span class="sub mono">{r.cve}</span>{/if}</td>
                  <td class="mono t-dim" style="font-size:12px">{app.site === 'all' ? r.location : pathOf(r)}</td>
                  <td class="t-dim nw">{r.check_id}</td>
                  <td class="t-dim nw">{pct(r.epss)}</td>
                  <td class="num t-dim nw">{r.age_days}d</td>
                </tr>
              {/each}
            </tbody>
          </table>
          {#if !rows.length}<div class="empty">{inSite.length ? 'No finding matches these filters.' : app.site === 'all' ? 'No open findings.' : 'Nothing open on this site.'}</div>{/if}
        </div>
      </section>

      <aside class="pane inspector" aria-label="Finding detail">
        {#if detail}
          {@const d = detail}
          <div class="sect">
            <div class="chips"><Sev sev={d.row.severity} kev={d.row.kev} /><span class="tag">{d.row.tier}</span>{#if d.row.age_days <= 1}<span class="tag warn">new</span>{/if}</div>
            <h2 style="margin:0;font-size:15px;line-height:1.3">{d.row.title}</h2>
          </div>
          <div class="sect">
            <dl class="kv">
              <dt>Where</dt><dd class="mono">{d.row.location}</dd>
              <dt>Score</dt><dd><b>{score(d.row.score)}</b> <span class="t-dim">= {d.score_base} severity × {d.score_context} site context × {d.score_exploit} exploit</span></dd>
              {#if d.row.cve}<dt>CVE</dt><dd class="mono">{d.row.cve}{d.row.epss != null ? ` · EPSS ${pct(d.row.epss)}` : ''}</dd>{/if}
              <dt>Check</dt><dd>{d.row.check_id}</dd>
              <dt>First seen</dt><dd>{when(d.row.first_seen)} · {d.row.age_days} days ago</dd>
            </dl>
          </div>
          <div class="sect"><span class="lbl">Request</span><pre class="code">{d.request}</pre></div>
          <div class="sect"><span class="lbl">Evidence (secrets redacted)</span><div>{d.note}</div>{#if d.snippet}<pre class="code">{d.snippet}</pre>{/if}</div>
          <div class="sect"><span class="lbl">How to fix</span><div style="line-height:1.6">{d.remediation}</div></div>
          <div class="actions">
            {#if d.report_scan_id !== null}<button class="btn primary" onclick={() => api.openReport(d.report_scan_id!).then((p) => app.say(`opened ${p}`)).catch((e) => app.say(String(e)))}>Open HTML report</button>{/if}
            <button class="btn" onclick={() => navigator.clipboard?.writeText(`${d.row.title}\n${d.row.location}\n${d.remediation}`).then(() => app.say('copied'))}>Copy</button>
          </div>
        {:else}
          <div class="empty">Select a finding to see its evidence and fix.</div>
        {/if}
      </aside>
    </div>
  </div>
</div>

{#if error}<div class="toast err" role="alert">✖ {error}</div>{/if}
