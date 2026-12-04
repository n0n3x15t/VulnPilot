<script lang="ts">
  import { api } from '../lib/api';
  import { PIPELINE, app } from '../lib/app.svelte';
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
  const oldest = $derived(findings.reduce<FindingRow | null>((a, f) => (!a || f.age_days > a.age_days ? f : a), null));
  const vulnPkgs = $derived(packages?.projects.reduce((a, p) => a + p.vulnerable, 0) ?? 0);

  /** 0–100: how exposed you are, weighted so one exploited vulnerability outweighs many low ones. */
  const exposure = $derived.by(() => {
    if (!o) return 0;
    const c = o.counts;
    return Math.min(100, Math.round(o.kev_matches.length * 22 + c.critical * 12 + c.high * 6 + c.medium * 2 + c.low * 0.6));
  });
  const expCls = $derived(exposure >= 67 ? 't-bad' : exposure >= 34 ? 't-warn' : exposure > 0 ? 't-info' : 't-good');

  // The pipeline mirrors a real scan: live while one runs, all-done once the last scan has saved.
  const stageState = (i: number) => (app.stageIdx >= 0 ? (i < app.stageIdx ? 'done' : i === app.stageIdx ? 'live' : '') : o?.last_scan ? 'done' : '');

  const worstFor = (id: string) => findings.filter((f) => f.host === id).sort((a, b) => b.score - a.score).slice(0, 2);
</script>

<div class="top">
  <h1>overview{#if o}<span class="dim">· exposure=<span class={expCls}>{exposure}</span> open={o.total_open} kev=<span class={o.kev_matches.length ? 't-bad' : 't-good'}>{o.kev_matches.length}</span></span>{/if}</h1>
  <span class="meta">{plural(targets.length, 'website')} · {plural(packages?.projects.length ?? 0, 'package project')}</span>
  <div class="right">
    <button class="cmd" onclick={() => (app.paletteOpen = true)} aria-label="Open command palette">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></svg>
      <span class="txt">search or run a command</span><kbd>⌘K</kbd>
    </button>
    <button class="btn" onclick={() => (app.addOpen = true)}>+ add site</button>
    <button class="btn primary" onclick={() => app.start({ hosts: targets.map((t) => t.host), active: false, nuclei: true })} disabled={app.running || !targets.length}>{#if app.running}● scanning…{:else}▶ scan all{/if}</button>
  </div>
</div>

{#if error}<div class="empty err">✖ {error}</div>{/if}

{#if o}
  <div class="stats">
    <div class="stat"><div class="k">Open</div><div class="v">{o.total_open}{#if o.last_scan}<span class="t-mute" style="font-size:12.5px;font-weight:500"> +{o.last_scan.new}/−{o.last_scan.resolved}</span>{/if}</div></div>
    <div class="stat"><div class="k">Exploited</div><div class="v" class:t-bad={o.kev_matches.length > 0}>{o.kev_matches.length}</div></div>
    <div class="stat"><div class="k">Critical</div><div class="v" class:cc={o.counts.critical > 0}>{o.counts.critical}</div></div>
    <div class="stat"><div class="k">High</div><div class="v" class:chg={o.counts.high > 0}>{o.counts.high}</div></div>
    <div class="stat"><div class="k">Medium</div><div class="v" class:cm={o.counts.medium > 0}>{o.counts.medium}</div></div>
    <div class="stat"><div class="k">Low</div><div class="v" class:cl={o.counts.low > 0}>{o.counts.low}</div></div>
    <div class="stat"><div class="k">Oldest</div><div class="v">{oldest ? `${oldest.age_days}d` : '–'}</div></div>
    <div class="stat"><div class="k">Vuln pkgs</div><div class="v" class:chg={vulnPkgs > 0}>{vulnPkgs}</div></div>
  </div>

  <div class="page">
    {#if o.kev_matches.length}
      <div class="kevbar">
        <span class="b"><svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M13 2 4.1 12.7a1 1 0 0 0 .8 1.6H11l-1 7.7 8.9-10.7a1 1 0 0 0-.8-1.6H12z"/></svg>{o.kev_matches.length} actively exploited {o.kev_matches.length === 1 ? 'vulnerability' : 'vulnerabilities'}</span>
        <span class="sub">{o.kev_matches.slice(0, 4).map((m) => `${m.cve} · ${m.location}${m.ransomware ? ' (ransomware)' : ''}`).join('   ·   ')}</span>
        <button class="btn sm" style="margin-left:auto" onclick={() => app.go('kev')}>kev feed →</button>
      </div>
    {:else if o.kev_catalog_size === 0}
      <div class="kevbar"><span class="b" style="color:var(--fg)">CISA known-exploited catalog not synced yet.</span><button class="btn sm" style="margin-left:auto" onclick={() => app.go('kev')}>sync →</button></div>
    {/if}

    <div class="pipe" aria-label="Scan pipeline">
      {#each PIPELINE as s, i (s)}
        {#if i}<span class="arr">→</span>{/if}
        <span class="stage {stageState(i)}"><span class="d"></span>{s}{#if stageState(i) === 'live' && s === 'checks'} · {app.scanHosts.filter((h) => h.state === 'done' || h.state === 'skipped').length}/{app.scanHosts.length}{/if}</span>
      {/each}
      <span style="margin-left:auto;color:var(--mute)">{#if app.running}running…{:else if o.last_scan}scan #{o.last_scan.id} · {when(o.last_scan.started_at)}{:else}no scan yet{/if}</span>
    </div>

    <div class="csplit">
      <section class="panel" aria-labelledby="as">
        <div class="ph"><h2 id="as">Attack surface <b>{sites.length}</b></h2><span class="hint">most urgent first</span></div>
        <div class="tree">
          {#each sites as s (s.id)}
            <button class="node host" onclick={() => app.openSite(s.id)}>
              <span>{s.name}</span>
              <span class="right">
                {#if s.kev}<span class="sev kev">KEV</span>{/if}
                {#if s.critical}<span class="cc">{s.critical}c</span>{/if}{#if s.high}<span class="chg">{s.high}h</span>{/if}{#if s.newCount}<span class="t-acc">+{s.newCount}</span>{/if}
                {#if !s.open}<span>{s.kind === 'website' && s.target?.last_scan_at == null ? 'never scanned' : 'clean'}</span>{/if}
              </span>
            </button>
            {#each worstFor(s.id) as f, i (f.key)}
              <button class="node sub2" onclick={() => app.openFinding(f.key, f.host)}>{i === worstFor(s.id).length - 1 ? '└─' : '├─'} <span class="at" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{f.title}</span></button>
            {/each}
          {/each}
          {#if !sites.length}<div class="empty">No websites yet. Press <kbd>n</kbd> to add one.</div>{/if}
        </div>
      </section>

      <section class="panel" aria-labelledby="ff">
        <div class="ph"><h2 id="ff">Fix first <b>{o.top.length}</b></h2><button class="btn sm" onclick={() => { app.site = 'all'; app.go('findings'); }}>all findings →</button></div>
        <div class="log">
          {#each o.top as r (r.key)}
            <button class="line" class:hot={r.kev} onclick={() => app.openFinding(r.key, r.host)}>
              <span class="ts">{score(r.score)}</span>
              <span class="lv"><Sev sev={r.severity} kev={r.kev} /></span>
              <span class="id">{r.title}</span>
              <span class="at">{r.location}</span>
              <span class="ts" style="margin-left:auto">{r.age_days}d</span>
            </button>
          {/each}
          {#if !o.top.length}<div class="empty">Nothing open.</div>{/if}
        </div>
      </section>
    </div>
  </div>
{:else if !error}
  <div class="empty">loading…</div>
{/if}
