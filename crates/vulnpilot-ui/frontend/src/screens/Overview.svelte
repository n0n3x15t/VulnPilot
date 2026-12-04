<script lang="ts">
  import { api } from '../lib/api';
  import { PIPELINE, app } from '../lib/app.svelte';
  import { plural, score, when } from '../lib/format';
  import { buildSites, rankSites, type Site } from '../lib/sites';
  import type { FindingRow, Overview, PackagesView, StackView, TargetRow } from '../lib/types';
  import Sev from '../components/Sev.svelte';

  let o = $state<Overview | null>(null);
  let targets = $state<TargetRow[]>([]);
  let findings = $state<FindingRow[]>([]);
  let packages = $state<PackagesView | null>(null);
  let stack = $state<StackView>({ sites: [], changes: [] });
  let error = $state<string | null>(null);

  $effect(() => {
    app.version;
    Promise.all([api.overview(), api.targets().catch(() => []), api.findings(), api.packages().catch(() => null), api.stackLatest().catch(() => ({ sites: [], changes: [] }))])
      .then(([ov, t, f, p, s]) => { o = ov; targets = t; findings = f; packages = p; stack = s; error = null; })
      .catch((e) => (error = String(e)));
  });

  const sites = $derived<Site[]>(rankSites(buildSites(targets, findings, packages?.projects ?? [])));
  const vulnPkgs = $derived(packages?.projects.reduce((a, p) => a + p.vulnerable, 0) ?? 0);
  const total = $derived(o ? o.counts.critical + o.counts.high + o.counts.medium + o.counts.low + o.counts.info : 0);
  const part = (n: number) => (total ? `${(n / total) * 100}%` : '0%');

  /** 0–100: how exposed you are, weighted so one exploited vulnerability outweighs many low ones. */
  const exposure = $derived.by(() => {
    if (!o) return 0;
    const c = o.counts;
    return Math.min(100, Math.round(o.kev_matches.length * 22 + c.critical * 12 + c.high * 6 + c.medium * 2 + c.low * 0.6));
  });
  const expCls = $derived(exposure >= 67 ? 't-bad' : exposure >= 34 ? 't-warn' : exposure > 0 ? 't-info' : 't-good');
  const expWord = $derived(exposure >= 67 ? 'high' : exposure >= 34 ? 'elevated' : exposure > 0 ? 'low' : 'clear');

  const stageState = (i: number) => (app.stageIdx >= 0 ? (i < app.stageIdx ? 'done' : i === app.stageIdx ? 'live' : '') : o?.last_scan ? 'done' : '');

  // technology stack, per site
  const stackOf = (host: string) => stack.sites.find((s) => s.host === host)?.techs ?? [];
  const techs = $derived(stack.sites.flatMap((s) => s.techs));
  const eol = $derived(techs.filter((t) => t.eol).length);
  const outdated = $derived(techs.filter((t) => t.newer_branch).length);
  const stackCves = $derived(techs.reduce((n, t) => n + t.cves.length, 0));

  // trend sparkline: total open per scan
  const trend = $derived(o?.trend ?? []);
  const spark = $derived.by(() => {
    if (trend.length < 2) return null;
    const max = Math.max(1, ...trend.map((p) => p.total));
    const x = (i: number) => (i / (trend.length - 1)) * 300;
    const y = (v: number) => 56 - (v / max) * 50;
    return { total: trend.map((p, i) => `${x(i)},${y(p.total)}`).join(' '), ch: trend.map((p, i) => `${x(i)},${y(p.critical_high)}`).join(' '), max };
  });
</script>

<div class="fill">
  <div class="top">
    <h1>overview<span class="dim">· {plural(targets.length, 'website')} · {plural(packages?.projects.length ?? 0, 'package project')}</span></h1>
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
    <div class="scroll ov">
      <!-- 1. the state of things, in three blocks -->
      <section class="ov-hero" aria-label="Summary">
        <div class="hb">
          <span class="lbl">exposure</span>
          <div class="big {expCls}">{exposure}<small> / 100 · {expWord}</small></div>
          <div class="sevbar" role="img" aria-label="Open findings by severity">
            <span style="width:{part(o.counts.critical)};background:var(--sev-crit)"></span><span style="width:{part(o.counts.high)};background:var(--sev-high)"></span><span style="width:{part(o.counts.medium)};background:var(--sev-med)"></span><span style="width:{part(o.counts.low)};background:var(--sev-low)"></span><span style="width:{part(o.counts.info)};background:var(--sev-info)"></span>
          </div>
          <div class="legend">
            <span><i style="background:var(--sev-crit)"></i>critical <b>{o.counts.critical}</b></span><span><i style="background:var(--sev-high)"></i>high <b>{o.counts.high}</b></span><span><i style="background:var(--sev-med)"></i>medium <b>{o.counts.medium}</b></span><span><i style="background:var(--sev-low)"></i>low <b>{o.counts.low}</b></span>
          </div>
          <div class="t-mute">{o.total_open} open{#if o.last_scan}{' · '}<span class="t-acc">+{o.last_scan.new}</span> new · <span class="t-good">−{o.last_scan.resolved}</span> fixed since the previous scan{/if}{#if vulnPkgs}{' · '}{vulnPkgs} vulnerable package{vulnPkgs === 1 ? '' : 's'}{/if}</div>
        </div>

        <div class="hb" class:alert={o.kev_matches.length > 0}>
          <span class="lbl">known exploited</span>
          <div class="big {o.kev_matches.length ? 't-bad' : 't-good'}">{o.kev_matches.length}<small> on CISA KEV</small></div>
          {#each o.kev_matches.slice(0, 3) as m (m.cve + m.location)}
            <button class="kline" onclick={() => app.go('kev')}><b>{m.cve}</b><span class="t-dim">{m.location}</span>{#if m.ransomware}<span class="tag bad">ransomware</span>{/if}</button>
          {/each}
          {#if !o.kev_matches.length && o.kev_catalog_size > 0}<div class="t-mute">None of the software versions we found is on the known-exploited list.</div>{/if}
          {#if o.kev_catalog_size === 0}<div class="t-mute">The CISA catalog has not been synced yet.</div><button class="btn sm" onclick={() => app.go('kev')}>sync the KEV feed →</button>{/if}
          {#if o.kev_matches.length > 3}<button class="btn sm" onclick={() => app.go('kev')}>+{o.kev_matches.length - 3} more →</button>{/if}
        </div>

        <div class="hb">
          <span class="lbl">last scan</span>
          {#if app.running}
            <div class="big t-acc">live<small> · {app.scanHosts.filter((h) => h.state === 'done' || h.state === 'skipped').length}/{app.scanHosts.length} sites</small></div>
          {:else if o.last_scan}
            <div class="big">#{o.last_scan.id}<small> · {when(o.last_scan.started_at)}</small></div>
            <div class="t-mute">{o.last_scan.mode} · {plural(o.last_scan.host_count, 'site')}{#if o.last_scan.unreachable}{' · '}<span class="t-warn">{o.last_scan.unreachable} unreachable</span>{/if}{#if o.last_scan.escalated}{' · '}<span class="t-bad">{o.last_scan.escalated} escalated</span>{/if}</div>
          {:else}
            <div class="big t-mute">none<small> yet</small></div>
          {/if}
          <div class="stages" aria-label="Scan pipeline">
            {#each PIPELINE as s, i (s)}<span class="stage {stageState(i)}"><span class="d"></span>{s}</span>{/each}
          </div>
          <div class="chips"><button class="btn sm" onclick={() => app.go('history')}>history →</button><button class="btn sm" onclick={() => app.go('scan')}>scan options →</button></div>
        </div>
      </section>

      <!-- 2. where to look: sites and the findings to fix first -->
      <div class="ov-main">
        <section class="panel" aria-labelledby="sites">
          <div class="ph"><h2 id="sites">Sites <b>{sites.length}</b></h2><span class="hint">most urgent first · click to open its findings</span></div>
          <div class="sitegrid head" aria-hidden="true"><span>site</span><span>findings</span><span></span><span>stack</span><span>scanned</span></div>
          {#each sites as s (s.id)}
            {@const st = stackOf(s.id)}
            <button class="sitegrid row" onclick={() => app.openSite(s.id)}>
              <span class="nm"><b>{s.name}</b>{#if s.kind === 'project'}<span class="tag">package</span>{/if}</span>
              <span class="sevbar sm" role="img" aria-label="{s.open} open">
                <span style="width:{s.bar.c};background:var(--sev-crit)"></span><span style="width:{s.bar.h};background:var(--sev-high)"></span><span style="width:{s.bar.m};background:var(--sev-med)"></span><span style="width:{s.bar.l};background:var(--sev-low)"></span>
              </span>
              <span class="cnt">
                {#if s.kev}<span class="tag bad">KEV</span>{/if}{#if s.critical}<span class="cc">{s.critical}c</span>{/if}{#if s.high}<span class="chg">{s.high}h</span>{/if}{#if s.medium}<span class="cm">{s.medium}m</span>{/if}{#if s.low}<span class="cl">{s.low}l</span>{/if}
                {#if !s.open}<span class="t-good">{s.kind === 'website' && s.target?.last_scan_at == null ? '' : 'clean'}</span>{/if}
              </span>
              <span class="stk">
                {#if st.length}{#if !st.some((t) => t.eol || t.cves.length)}<span class="t-dim">{st.length} tech</span>{/if}{#if st.some((t) => t.eol)}<span class="tag bad">{st.filter((t) => t.eol).length} EOL</span>{/if}{#if st.reduce((n, t) => n + t.cves.length, 0)}<span class="tag warn">{st.reduce((n, t) => n + t.cves.length, 0)} CVE</span>{/if}{:else}<span class="t-mute">–</span>{/if}
              </span>
              <span class="t-mute">{s.kind === 'website' ? (s.target?.last_scan_at ? when(s.target.last_scan_at) : 'never') : ''}</span>
            </button>
          {/each}
          {#if !sites.length}<div class="empty">No websites yet. Press <kbd>n</kbd> to add one.</div>{/if}
        </section>

        <section class="panel" aria-labelledby="ff">
          <div class="ph"><h2 id="ff">Fix first <b>{o.top.length}</b></h2><button class="btn sm" onclick={() => { app.site = 'all'; app.go('findings'); }}>all findings →</button></div>
          {#each o.top as r (r.key)}
            <button class="fixrow" class:hot={r.kev} onclick={() => app.openFinding(r.key, r.host)}>
              <span class="sc">{score(r.score)}</span>
              <span class="tx"><b>{r.title}</b><span class="t-dim">{r.location}</span></span>
              <span class="rt"><Sev sev={r.severity} kev={r.kev} /><span class="t-mute">{r.age_days}d</span></span>
            </button>
          {/each}
          {#if !o.top.length}<div class="empty">Nothing open.</div>{/if}
        </section>
      </div>

      <!-- 3. direction of travel, stack health, what changed -->
      <div class="ov-foot">
        <section class="panel">
          <div class="ph"><h2>Trend</h2><span class="hint">open findings per scan</span></div>
          <div class="pbody">
            {#if spark}
              <svg viewBox="0 0 300 60" preserveAspectRatio="none" class="spark" role="img" aria-label="Open findings over the last scans">
                <polyline points={spark.total} fill="none" stroke="var(--dim)" stroke-width="1.6" vector-effect="non-scaling-stroke" />
                <polyline points={spark.ch} fill="none" stroke="var(--sev-high)" stroke-width="2" vector-effect="non-scaling-stroke" />
              </svg>
              <div class="legend"><span><i style="background:var(--dim)"></i>all open · max {spark.max}</span><span><i style="background:var(--sev-high)"></i>critical + high</span></div>
            {:else}<div class="t-mute">The trend appears after the second scan.</div>{/if}
          </div>
        </section>

        <section class="panel">
          <div class="ph"><h2>Stack health</h2><button class="btn sm" onclick={() => app.go('stack')}>open stack →</button></div>
          <div class="pbody">
            {#if techs.length}
              <div class="mini"><div><b>{techs.length}</b><span>technologies</span></div><div><b class:t-bad={eol}>{eol}</b><span>end of life</span></div><div><b class:t-warn={outdated}>{outdated}</b><span>outdated</span></div><div><b class:t-bad={stackCves}>{stackCves}</b><span>known CVEs</span></div></div>
            {:else}<div class="t-mute">No stack detected yet.</div><button class="btn sm" onclick={() => app.go('stack')}>detect the stack →</button>{/if}
          </div>
        </section>

        <section class="panel">
          <div class="ph"><h2>Recent stack changes</h2><span class="hint">{stack.changes.length} logged</span></div>
          <div class="pbody">
            {#each stack.changes.slice(0, 4) as c, i (i)}
              <div class="chg-row"><span class="g {c.kind}">{c.kind === 'appeared' ? '+' : c.kind === 'removed' ? '−' : c.kind === 'downgrade' ? '↓' : c.kind === 'hidden' ? '?' : '↑'}</span><b>{c.name}</b><span class="t-mute">{c.host}</span><span class="t-dim">{c.kind}</span></div>
            {/each}
            {#if !stack.changes.length}<div class="t-mute">Nothing has changed between detections.</div>{/if}
          </div>
        </section>
      </div>
    </div>
  {:else if !error}
    <div class="empty">loading…</div>
  {/if}
</div>
