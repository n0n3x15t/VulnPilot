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
  const oldest = $derived(findings.reduce<FindingRow | null>((a, f) => (!a || f.age_days > a.age_days ? f : a), null));
  const vulnPkgs = $derived(packages?.projects.reduce((a, p) => a + p.vulnerable, 0) ?? 0);
  const neverScanned = $derived(targets.filter((t) => t.last_scan_at == null).length);

  // Overall exposure index (0–100) from open findings, weighted by severity, with KEV dominating.
  const exposure = $derived.by(() => {
    if (!o) return 0;
    const c = o.counts;
    return Math.min(100, Math.round(o.kev_matches.length * 22 + c.critical * 12 + c.high * 6 + c.medium * 2 + c.low * 0.6));
  });
  const band = $derived(exposure >= 67 ? 'bad' : exposure >= 34 ? 'warn' : exposure > 0 ? 'low' : 'good');
  const ringColor = $derived(band === 'bad' ? 'var(--bad)' : band === 'warn' ? 'var(--acc)' : band === 'low' ? 'var(--info)' : 'var(--good)');
  const lead = $derived(band === 'bad' ? 'Critical exposure' : band === 'warn' ? 'Elevated exposure' : band === 'low' ? 'Low exposure' : 'All clear');
  const desc = $derived.by(() => {
    if (!o) return '';
    if (o.kev_matches.length) return `${plural(o.kev_matches.length, 'actively-exploited vulnerability', 'actively-exploited vulnerabilities')} and ${o.counts.critical + o.counts.high} other critical/high across ${plural(targets.length, 'site')}.`;
    if (o.counts.critical || o.counts.high) return `${o.counts.critical} critical, ${o.counts.high} high open across ${plural(targets.length, 'site')}. No known-exploited matches.`;
    return o.total_open ? `${plural(o.total_open, 'open finding')}, none critical or exploited.` : 'No open findings. Keep scanning to stay current.';
  });

  const trend = $derived(o?.trend ?? []);
  const trendDelta = $derived.by(() => {
    if (trend.length < 2 || !trend[0].critical_high) return null;
    return Math.round(((trend[trend.length - 1].critical_high - trend[0].critical_high) / trend[0].critical_high) * 100);
  });

  // severity distribution
  const dist = $derived.by(() => {
    const c = o?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 };
    const parts = [
      { k: 'Critical', n: c.critical, v: 'var(--sev-crit)' },
      { k: 'High', n: c.high, v: 'var(--sev-high)' },
      { k: 'Medium', n: c.medium, v: 'var(--sev-med)' },
      { k: 'Low', n: c.low, v: 'var(--sev-low)' },
    ];
    const total = parts.reduce((a, p) => a + p.n, 0) || 1;
    return { parts, total };
  });

  // trend area chart path
  const spark = $derived.by(() => {
    const t = trend;
    if (t.length < 2) return null;
    const w = 100, h = 100, max = Math.max(1, ...t.map((x) => x.critical_high));
    const pts = t.map((x, i) => [(i / (t.length - 1)) * w, h - (x.critical_high / max) * (h - 8) - 4]);
    const line = pts.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(' ');
    const area = `${line} L${w} ${h} L0 ${h} Z`;
    return { line, area };
  });
</script>

<div class="page">
  <header class="pagehead">
    <div class="tt">
      <h1>Overview</h1>
      <span class="meta">{plural(targets.length, 'website')} · {plural(packages?.projects.length ?? 0, 'package project')}{#if o?.last_scan} · last scan #{o.last_scan.id} {when(o.last_scan.started_at)}{/if}</span>
    </div>
    <div class="right">
      <button class="cmd" onclick={() => (app.paletteOpen = true)} aria-label="Open command palette">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></svg>
        <span class="txt">Search or run a command</span><kbd>⌘K</kbd>
      </button>
      <button class="btn" onclick={() => (app.addOpen = true)}>Add site</button>
      <button class="btn primary" onclick={() => app.start({ hosts: targets.map((t) => t.host), active: false, nuclei: true })} disabled={app.running || !targets.length}>
        {#if app.running}Scanning…{:else}▶ Scan all{/if}
      </button>
    </div>
  </header>

  {#if error}<div class="card pad"><div class="err">✖ {error}</div></div>{/if}

  {#if o}
    <section class="hero">
      <div class="posture">
        <div class="ringwrap" style="--v:{exposure};--c:{ringColor}">
          <div class="ring" style="--v:{exposure};--c:{ringColor}"></div>
          <div class="num"><b style="color:{ringColor}">{exposure}</b><small>exposure</small></div>
        </div>
        <div class="pinfo">
          <div class="lead">{lead}</div>
          <div class="desc">{desc}</div>
          {#if trendDelta !== null}
            <span class="pill {trendDelta <= 0 ? 'good' : 'bad'}">{trendDelta <= 0 ? '▼' : '▲'} {Math.abs(trendDelta)}% crit+high vs first scan</span>
          {:else if o.last_scan}
            <span class="pill {o.last_scan.new ? 'warn' : 'good'}">+{o.last_scan.new} new · −{o.last_scan.resolved} fixed last scan</span>
          {/if}
        </div>
      </div>

      <div class="metrics">
        <div class="metric"><div class="k">Open</div><div class="v">{o.total_open}</div><div class="s">{o.last_scan ? `+${o.last_scan.new} / −${o.last_scan.resolved}` : 'no scan yet'}</div></div>
        <div class="metric" class:hot={o.kev_matches.length > 0}><div class="k">Exploited</div><div class="v">{o.kev_matches.length}</div><div class="s">CISA KEV</div></div>
        <div class="metric" class:hot={o.counts.critical > 0}><div class="k">Critical</div><div class="v">{o.counts.critical}</div><div class="s">incl. exploited</div></div>
        <div class="metric" class:warm={o.counts.high > 0}><div class="k">High</div><div class="v">{o.counts.high}</div><div class="s">{o.counts.medium} med · {o.counts.low} low</div></div>
        <div class="metric"><div class="k">Oldest open</div><div class="v">{oldest ? `${oldest.age_days}d` : '–'}</div><div class="s">{oldest?.title ?? 'nothing open'}</div></div>
        <div class="metric" class:warm={vulnPkgs > 0}><div class="k">Packages</div><div class="v">{vulnPkgs}</div><div class="s">vulnerable deps</div></div>
      </div>

      {#if o.kev_matches.length}
        <div class="kevstrip">
          <span class="bolt"><svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M13 2 4.1 12.7a1 1 0 0 0 .8 1.6H11l-1 7.7 8.9-10.7a1 1 0 0 0-.8-1.6H12z"/></svg></span>
          <div style="min-width:0">
            <b>{o.kev_matches.length} actively exploited {o.kev_matches.length === 1 ? 'vulnerability affects you' : 'vulnerabilities affect you'}</b>
            <div class="sub">{o.kev_matches.slice(0, 3).map((m) => `${m.cve} · ${m.location}${m.ransomware ? ' · ransomware' : ''}`).join('      ')}</div>
          </div>
          <button class="btn sm" style="margin-left:auto" onclick={() => app.go('kev')}>Open KEV feed →</button>
        </div>
      {:else if o.kev_catalog_size === 0}
        <div class="kevstrip" style="background:var(--warn-bg);border-color:var(--line)">
          <span class="bolt" style="background:var(--acc-soft);color:var(--acc-text)">i</span>
          <b style="color:var(--fg)">The CISA known-exploited catalog hasn’t been synced yet.</b>
          <button class="btn sm" style="margin-left:auto" onclick={() => app.go('kev')}>Sync it →</button>
        </div>
      {/if}
    </section>

    <div class="card pad">
      <div class="sevsplit">
        <div class="track" role="img" aria-label="open findings by severity">
          {#each dist.parts as p (p.k)}{#if p.n}<span style="width:{(p.n / dist.total) * 100}%;background:{p.v}"></span>{/if}{/each}
        </div>
        <div class="legend">
          {#each dist.parts as p (p.k)}
            <span class="lg"><span class="sw" style="background:{p.v}"></span>{p.k} <b>{p.n}</b></span>
          {/each}
          <span class="lg" style="margin-left:auto">{neverScanned ? `${neverScanned} never scanned` : `${targets.length} sites covered`}</span>
        </div>
      </div>
    </div>

    <div class="grid2">
      <section class="card" aria-labelledby="ws">
        <div class="ch"><h2 id="ws">Websites</h2><span class="hint">most urgent first · click for findings</span></div>
        <div class="cb">
          {#each sites as s (s.id)}
            <button class="wrow" onclick={() => app.openSite(s.id)}>
              <span class="nm">
                <span class="h">{s.name}</span>
                <span class="s">{s.kind === 'project' ? 'package project' : s.target ? `${s.target.exposure} · ${s.target.data_sensitivity} data${s.target.active_ok ? ' · active-ok' : ''}` : 'not in scope'}</span>
              </span>
              <span class="sevbar">
                <span class="c" style="width:{s.bar.c}"></span><span class="h" style="width:{s.bar.h}"></span><span class="m" style="width:{s.bar.m}"></span><span class="l" style="width:{s.bar.l}"></span>
              </span>
              <span class="rt">{#if s.worst}<Sev sev={s.worst} kev={s.kev > 0} />{:else}<span class="t-mute">clear</span>{/if}</span>
              <span class="num">{s.open || '–'}{#if s.newCount}<span class="t-acc"> +{s.newCount}</span>{/if}</span>
            </button>
          {/each}
          {#if !sites.length}<div class="empty">No websites yet. Press <kbd>n</kbd> to add one.</div>{/if}
        </div>
      </section>

      <section class="card" aria-labelledby="ff">
        <div class="ch"><h2 id="ff">Fix first</h2><button class="btn sm" onclick={() => { app.site = 'all'; app.go('findings'); }}>All →</button></div>
        <div class="prio">
          {#each o.top as r (r.key)}
            <button class="p" onclick={() => app.openFinding(r.key, r.host)}>
              <span class="sc" style="color:{r.kev ? 'var(--bad)' : r.severity === 'critical' ? 'var(--sev-crit)' : r.severity === 'high' ? 'var(--sev-high)' : 'var(--fg2)'}">{score(r.score)}</span>
              <span class="tx"><span class="t">{r.title}</span><span class="l">{r.location}</span></span>
              <Sev sev={r.severity} kev={r.kev} />
            </button>
          {/each}
          {#if !o.top.length}<div class="empty">Nothing open. 🎉</div>{/if}
        </div>
      </section>
    </div>

    {#if spark}
      <section class="card">
        <div class="trend">
          <div class="thead">
            <span class="t-mute">Critical + high after each scan · {plural(trend.length, 'scan')}</span>
            {#if trendDelta !== null}<span class={trendDelta <= 0 ? 't-good' : 't-bad'}>{trendDelta <= 0 ? '▼ down' : '▲ up'} {Math.abs(trendDelta)}%</span>{/if}
          </div>
          <svg class="spark" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
            <defs><linearGradient id="tg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--acc)" stop-opacity="0.35"/><stop offset="1" stop-color="var(--acc)" stop-opacity="0"/></linearGradient></defs>
            <path d={spark.area} fill="url(#tg)"/>
            <path d={spark.line} fill="none" stroke="var(--acc)" stroke-width="1.8" vector-effect="non-scaling-stroke" stroke-linejoin="round" stroke-linecap="round"/>
          </svg>
        </div>
      </section>
    {/if}
  {:else if !error}
    <div class="card pad"><div class="empty">loading…</div></div>
  {/if}
</div>
