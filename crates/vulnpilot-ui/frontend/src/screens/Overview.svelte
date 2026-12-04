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

  const exposure = $derived.by(() => {
    if (!o) return 0;
    const c = o.counts;
    return Math.min(100, Math.round(o.kev_matches.length * 22 + c.critical * 12 + c.high * 6 + c.medium * 2 + c.low * 0.6));
  });
  const band = $derived(exposure >= 67 ? 'bad' : exposure >= 34 ? 'warn' : exposure > 0 ? 'low' : 'good');
  const expColor = $derived(band === 'bad' ? 'var(--bad)' : band === 'warn' ? 'var(--acc)' : band === 'low' ? 'var(--info)' : 'var(--good)');
  const lead = $derived(band === 'bad' ? 'Critical' : band === 'warn' ? 'Elevated' : band === 'low' ? 'Low' : 'All clear');

  const lastScan = (s: Site) => s.kind === 'project' ? (packages?.last_audit_at ? `audited ${when(packages.last_audit_at)}` : '–') : when(s.target?.last_scan_at);
</script>

<div class="page">
  <header class="pagehead">
    <div class="tt">
      <h1>Overview</h1>
      <span class="meta">{plural(targets.length, 'website')} · {plural(packages?.projects.length ?? 0, 'package project')}{#if o?.last_scan}&nbsp;· last scan #{o.last_scan.id} {when(o.last_scan.started_at)}{/if}</span>
    </div>
    <div class="right">
      <button class="cmd" onclick={() => (app.paletteOpen = true)} aria-label="Open command palette">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></svg>
        <span class="txt">Search or run a command</span><kbd>⌘K</kbd>
      </button>
      <button class="btn" onclick={() => (app.addOpen = true)}>Add site</button>
      <button class="btn primary" onclick={() => app.start({ hosts: targets.map((t) => t.host), active: false, nuclei: true })} disabled={app.running || !targets.length}>{#if app.running}Scanning…{:else}▶ Scan all{/if}</button>
    </div>
  </header>

  {#if error}<div class="panel"><div class="err" style="padding:16px">✖ {error}</div></div>{/if}

  {#if o}
    <div class="ribbon">
      <div class="kpi exp">
        <div class="k">Exposure · {lead}</div>
        <div class="exprow"><b style="color:{expColor}">{exposure}</b><div class="expmeter"><span style="width:{exposure}%;background:{expColor}"></span></div></div>
      </div>
      <div class="kpi"><div class="k">Open</div><div class="v">{o.total_open}{#if o.last_scan}<small>+{o.last_scan.new}/−{o.last_scan.resolved}</small>{/if}</div></div>
      <div class="kpi" class:hot={o.kev_matches.length > 0}><div class="k">Exploited</div><div class="v">{o.kev_matches.length}</div></div>
      <div class="kpi" class:hot={o.counts.critical > 0}><div class="k">Critical</div><div class="v">{o.counts.critical}</div></div>
      <div class="kpi" class:warm={o.counts.high > 0}><div class="k">High</div><div class="v">{o.counts.high}</div></div>
      <div class="kpi"><div class="k">Medium</div><div class="v">{o.counts.medium}</div></div>
      <div class="kpi"><div class="k">Low</div><div class="v">{o.counts.low}</div></div>
      <div class="kpi"><div class="k">Oldest</div><div class="v">{oldest ? `${oldest.age_days}d` : '–'}</div></div>
      <div class="kpi" class:warm={vulnPkgs > 0}><div class="k">Vuln pkgs</div><div class="v">{vulnPkgs}</div></div>
    </div>

    {#if o.kev_matches.length}
      <div class="kevbar">
        <span class="b"><svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor"><path d="M13 2 4.1 12.7a1 1 0 0 0 .8 1.6H11l-1 7.7 8.9-10.7a1 1 0 0 0-.8-1.6H12z"/></svg>{o.kev_matches.length} actively exploited {o.kev_matches.length === 1 ? 'vulnerability' : 'vulnerabilities'}</span>
        <span class="sub">{o.kev_matches.slice(0, 4).map((m) => `${m.cve} · ${m.location}${m.ransomware ? ' (ransomware)' : ''}`).join('   ·   ')}</span>
        <button class="btn sm" style="margin-left:auto" onclick={() => app.go('kev')}>KEV feed →</button>
      </div>
    {:else if o.kev_catalog_size === 0}
      <div class="kevbar" style="background:var(--warn-bg);border-color:var(--line)"><span class="b" style="color:var(--fg)">CISA known-exploited catalog not synced yet.</span><button class="btn sm" style="margin-left:auto" onclick={() => app.go('kev')}>Sync →</button></div>
    {/if}

    <div class="grid2">
      <section class="panel" aria-labelledby="ws">
        <div class="ph"><h2 id="ws">Websites &amp; projects</h2><span class="hint">{neverScanned ? `${neverScanned} never scanned · ` : ''}most urgent first</span></div>
        <div class="scroll">
          <table class="tbl dense">
            <thead><tr><th>Host</th><th style="width:116px">Risk</th><th class="num">Open</th><th class="num" title="critical">C</th><th class="num" title="high">H</th><th class="num" title="medium">M</th><th class="num" title="low">L</th><th>Worst</th><th class="num">New</th><th>Last scan</th></tr></thead>
            <tbody>
              {#each sites as s (s.id)}
                <tr class="click" onclick={() => app.openSite(s.id)}>
                  <td><span class="mono">{s.name}</span><span class="sub">{s.kind === 'project' ? 'package project' : s.target ? `${s.target.exposure} · ${s.target.data_sensitivity}${s.target.active_ok ? ' · active-ok' : ''}` : 'not in scope'}</span></td>
                  <td><span class="minibar"><span class="c" style="width:{s.bar.c}"></span><span class="h" style="width:{s.bar.h}"></span><span class="m" style="width:{s.bar.m}"></span><span class="l" style="width:{s.bar.l}"></span></span></td>
                  <td class="cnum">{s.open || '–'}</td>
                  <td class="cnum {s.critical ? 'cc' : 'cz'}">{s.critical || '·'}</td>
                  <td class="cnum {s.high ? 'chg' : 'cz'}">{s.high || '·'}</td>
                  <td class="cnum {s.medium ? 'cm' : 'cz'}">{s.medium || '·'}</td>
                  <td class="cnum {s.low ? 'cl' : 'cz'}">{s.low || '·'}</td>
                  <td>{#if s.worst}<Sev sev={s.worst} kev={s.kev > 0} />{:else}<span class="t-mute">–</span>{/if}</td>
                  <td class="cnum t-acc">{s.newCount ? `+${s.newCount}` : ''}</td>
                  <td class="t-dim nw">{lastScan(s)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
          {#if !sites.length}<div class="empty">No websites yet. Press <kbd>n</kbd> to add one.</div>{/if}
        </div>
      </section>

      <section class="panel" aria-labelledby="ff">
        <div class="ph"><h2 id="ff">Fix first</h2><button class="btn sm" onclick={() => { app.site = 'all'; app.go('findings'); }}>All findings →</button></div>
        <div class="scroll">
          <table class="tbl dense">
            <thead><tr><th class="num">Score</th><th>Severity</th><th>Finding</th></tr></thead>
            <tbody>
              {#each o.top as r (r.key)}
                <tr class="click" onclick={() => app.openFinding(r.key, r.host)}>
                  <td class="cnum" style="color:{r.kev ? 'var(--bad)' : r.severity === 'critical' ? 'var(--sev-crit)' : r.severity === 'high' ? 'var(--sev-high)' : 'var(--fg2)'};font-weight:700">{score(r.score)}</td>
                  <td><Sev sev={r.severity} kev={r.kev} /></td>
                  <td>{r.title}<span class="sub mono">{r.location}</span></td>
                </tr>
              {/each}
            </tbody>
          </table>
          {#if !o.top.length}<div class="empty">Nothing open.</div>{/if}
        </div>
      </section>
    </div>
  {:else if !error}
    <div class="panel"><div class="empty">loading…</div></div>
  {/if}
</div>
