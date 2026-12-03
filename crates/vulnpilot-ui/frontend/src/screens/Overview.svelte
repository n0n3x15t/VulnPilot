<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { plural, score, when } from '../lib/format';
  import { buildSites, rankSites, type Site } from '../lib/sites';
  import type { FindingRow, Overview, PackagesView, TargetRow } from '../lib/types';
  import Sev from '../components/Sev.svelte';

  let o = $state<Overview | null>(null);
  let targets = $state<TargetRow[]>([]);
  let findings = $state<FindingRow[]>([]);
  let packages = $state<PackagesView | null>(null);
  let error = $state<string | null>(null);

  $effect(() => {
    app.version;
    Promise.all([api.overview(), api.targets().catch(() => []), api.findings(), api.packages().catch(() => null)])
      .then(([ov, t, f, p]) => { o = ov; targets = t; findings = f; packages = p; error = null; })
      .catch((e) => (error = String(e)));
  });

  const sites = $derived<Site[]>(rankSites(buildSites(targets, findings, packages?.projects ?? [])));
  const maxTrend = $derived(Math.max(1, ...(o?.trend.map((t) => t.critical_high) ?? [1])));
  const trendDelta = $derived.by(() => {
    const t = o?.trend ?? [];
    if (t.length < 2 || !t[0].critical_high) return null;
    return Math.round(((t[t.length - 1].critical_high - t[0].critical_high) / t[0].critical_high) * 100);
  });
  const oldest = $derived(findings.reduce<FindingRow | null>((a, f) => (!a || f.age_days > a.age_days ? f : a), null));
  const vulnPkgs = $derived(packages?.projects.reduce((a, p) => a + p.vulnerable, 0) ?? 0);
  const neverScanned = $derived(targets.filter((t) => t.last_scan_at == null).length);
</script>

<div class="top">
  <h1>Overview</h1>
  <span class="meta">{plural(targets.length, 'website')} · {plural(packages?.projects.length ?? 0, 'package project')}{#if o?.last_scan} · last scan #{o.last_scan.id} {when(o.last_scan.started_at)}{/if}</span>
  <div class="right">
    <button class="field" style="min-width:240px;cursor:pointer" onclick={() => (app.paletteOpen = true)} aria-label="Open command palette">
      <span style="flex:1;text-align:left">Search or run a command</span><kbd>⌘K</kbd>
    </button>
    <button class="btn" onclick={() => (app.addOpen = true)}>Add site</button>
    <button class="btn primary" onclick={() => app.start({ hosts: targets.map((t) => t.host), active: false, nuclei: true })} disabled={app.running || !targets.length}>Scan all</button>
  </div>
</div>

{#if error}<div class="empty err">✖ {error}</div>{/if}

{#if o}
  {#if o.kev_matches.length}
    <div class="alertbar" role="alert">
      <b>{o.kev_matches.length} actively exploited {o.kev_matches.length === 1 ? 'vulnerability affects' : 'vulnerabilities affect'} you</b>
      {#each o.kev_matches.slice(0, 3) as m (m.cve + m.location)}<span class="sub">{m.cve} · {m.location}{m.due_date ? ` · due ${m.due_date}` : ''}{m.ransomware ? ' · ransomware' : ''}</span>{/each}
      <button class="btn" style="margin-left:auto" onclick={() => app.go('kev')}>Open KEV feed →</button>
    </div>
  {:else if o.kev_catalog_size === 0}
    <div class="alertbar" style="background:var(--warn-bg);border-color:var(--line);color:var(--fg)">The CISA known-exploited catalog has not been synced yet. <button class="btn" style="margin-left:auto" onclick={() => app.go('kev')}>Sync it →</button></div>
  {/if}

  <div class="stats">
    <div class="stat"><div class="k">Open</div><div class="v">{o.total_open}</div><div class="s">{o.last_scan ? `+${o.last_scan.new} / −${o.last_scan.resolved} last scan` : 'no scan yet'}</div></div>
    <div class="stat"><div class="k">Exploited</div><div class="v" class:t-bad={o.kev_matches.length > 0}>{o.kev_matches.length}</div><div class="s">CISA KEV matches</div></div>
    <div class="stat"><div class="k">Critical</div><div class="v" class:t-bad={o.counts.critical > 0}>{o.counts.critical}</div><div class="s">incl. exploited</div></div>
    <div class="stat"><div class="k">High</div><div class="v" class:t-acc={o.counts.high > 0}>{o.counts.high}</div><div class="s">{o.counts.medium} medium · {o.counts.low} low</div></div>
    <div class="stat"><div class="k">Oldest open</div><div class="v">{oldest ? `${oldest.age_days}d` : '–'}</div><div class="s" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{oldest?.title ?? ''}</div></div>
    <div class="stat"><div class="k">Websites</div><div class="v">{targets.length}</div><div class="s">{neverScanned ? `${neverScanned} never scanned` : 'all scanned'}</div></div>
    <div class="stat"><div class="k">Packages</div><div class="v" class:t-acc={vulnPkgs > 0}>{vulnPkgs}</div><div class="s">vulnerable</div></div>
  </div>

  <div class="split">
    <section class="pane grow" aria-labelledby="ws">
      <div class="ph"><h2 id="ws">Websites</h2><span class="hint">most urgent first · click to see findings</span></div>
      <div class="scroll">
        <table class="tbl">
          <thead><tr><th>Website</th><th style="width:160px">Risk</th><th>Open</th><th>Worst</th><th>New</th><th>Last scan</th></tr></thead>
          <tbody>
            {#each sites as s (s.id)}
              <tr class="click" onclick={() => app.openSite(s.id)}>
                <td><span class="mono">{s.name}</span><span class="sub">{s.kind === 'project' ? 'package project' : s.target ? `${s.target.exposure} · ${s.target.data_sensitivity} data${s.target.active_ok ? ' · active ok' : ''}` : 'not in scope'}</span></td>
                <td><div class="sevbar" style="height:6px;margin-top:6px"><span class="c" style="width:{s.bar.c}"></span><span class="h" style="width:{s.bar.h}"></span><span class="m" style="width:{s.bar.m}"></span><span class="l" style="width:{s.bar.l}"></span></div></td>
                <td class="mono">{s.open || '–'}</td>
                <td>{#if s.worst}<Sev sev={s.worst} kev={s.kev > 0} />{:else}<span class="t-mute">–</span>{/if}</td>
                <td class="mono t-acc">{s.newCount ? `+${s.newCount}` : ''}</td>
                <td class="t-dim nw">{s.kind === 'project' ? (packages?.last_audit_at ? `audited ${when(packages.last_audit_at)}` : '–') : when(s.target?.last_scan_at)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if !sites.length}<div class="empty">No websites yet. Press <kbd>n</kbd> to add one.</div>{/if}
      </div>
      {#if o.trend.length > 1}
        <div class="sect" style="margin-top:auto;border-top:1px solid var(--line);border-bottom:0">
          <div style="display:flex;justify-content:space-between;font-size:12px"><span class="t-mute">Critical + high after each scan</span>
            {#if trendDelta !== null}<span class={trendDelta <= 0 ? 't-good' : 't-bad'}>{trendDelta <= 0 ? 'down' : 'up'} {Math.abs(trendDelta)}%</span>{/if}</div>
          <div aria-hidden="true" style="display:flex;align-items:flex-end;gap:4px;height:64px">
            {#each o.trend as t (t.scan_id)}<span title="scan #{t.scan_id}: {t.critical_high}" style="flex:1;height:{Math.max(3, (t.critical_high / maxTrend) * 100)}%;background:var(--acc);opacity:.85;border-radius:2px"></span>{/each}
          </div>
        </div>
      {/if}
    </section>

    <aside class="pane inspector" aria-labelledby="ff">
      <div class="ph"><h2 id="ff">Fix first, across everything</h2><button class="btn" onclick={() => { app.site = 'all'; app.go('findings'); }}>All findings →</button></div>
      {#each o.top as r (r.key)}
        <button class="item" onclick={() => app.openFinding(r.key, r.host)} style="flex-direction:row;gap:10px;align-items:baseline">
          <span class="mono t-dim" style="flex:0 0 34px">{score(r.score)}</span>
          <Sev sev={r.severity} kev={r.kev} />
          <span style="flex:1;min-width:0">{r.title}<span class="sub mono">{r.location}</span></span>
        </button>
      {/each}
      {#if !o.top.length}<div class="empty">Nothing open.</div>{/if}
    </aside>
  </div>
{:else if !error}
  <div class="empty">loading…</div>
{/if}
