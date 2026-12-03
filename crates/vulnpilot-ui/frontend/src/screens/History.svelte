<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { duration, when } from '../lib/format';
  import type { DiffView, HistoryRow } from '../lib/types';
  import Sev from '../components/Sev.svelte';

  let rows = $state<HistoryRow[]>([]);
  let error = $state<string | null>(null);
  let selected = $state<number | null>(null);
  let diff = $state<DiffView | null>(null);
  let range = $state<'7' | '30' | 'all'>('30');
  let kind = $state<'all' | 'scans' | 'audits'>('all');

  $effect(() => { app.version; api.history().then((v) => { rows = v; error = null; if (selected === null && v.length) selected = v[0].id; }).catch((e) => (error = String(e))); });
  $effect(() => { if (selected === null) { diff = null; return; } api.scanDiff(selected).then((d) => (diff = d)).catch((e) => app.say(String(e))); });

  const cutoff = $derived(range === 'all' ? 0 : Date.now() - Number(range) * 86400000);
  const shown = $derived(rows.filter((r) => new Date(r.started_at).getTime() >= cutoff && (kind === 'all' || (kind === 'audits') === (r.mode === 'audit'))));
  const chart = $derived([...shown].filter((r) => r.mode !== 'audit').reverse());
  const maxTotal = $derived(Math.max(1, ...chart.map((r) => r.counts.critical + r.counts.high + r.counts.medium + r.counts.low + r.counts.info)));
  const sel = $derived(rows.find((r) => r.id === selected) ?? null);
  const h = (n: number) => `${(n / maxTotal) * 100}%`;
</script>

<div class="top">
  <h1>History</h1>
  <span class="meta">{rows.length} runs · {rows.filter((r) => r.mode !== 'audit').length} scans · {rows.filter((r) => r.mode === 'audit').length} audits</span>
  <div class="right">
    <div class="chips" role="group" aria-label="Kind">{#each [['all', 'all'], ['scans', 'scans'], ['audits', 'audits']] as [k, l] (k)}<button class="chip" class:on={kind === k} aria-pressed={kind === k} onclick={() => (kind = k as typeof kind)}>{l}</button>{/each}</div>
    <div class="chips" role="group" aria-label="Range">{#each [['7', '7 days'], ['30', '30 days'], ['all', 'all time']] as [k, l] (k)}<button class="chip" class:on={range === k} aria-pressed={range === k} onclick={() => (range = k as typeof range)}>{l}</button>{/each}</div>
  </div>
</div>

{#if error}<div class="empty err">✖ {error}</div>{/if}

{#if chart.length}
  <section aria-labelledby="tl" style="padding:12px 16px 10px;border-bottom:1px solid var(--line)">
    <div style="display:flex;flex-wrap:wrap;gap:16px;align-items:baseline;margin-bottom:10px;font-size:12px">
      <h2 id="tl" style="margin:0;font-size:13px">Open findings after each scan</h2>
      <span class="t-dim"><span class="dot" style="background:var(--bar-crit)"></span> critical · <span class="dot" style="background:var(--bar-high)"></span> high · <span class="dot" style="background:var(--bar-med)"></span> medium · <span class="dot" style="background:var(--bar-low)"></span> low/info</span>
    </div>
    <div style="display:flex;align-items:flex-end;gap:6px;height:120px" aria-hidden="true">
      {#each chart as r (r.id)}
        <button style="flex:1;height:100%;display:flex;flex-direction:column;justify-content:flex-end;gap:4px;background:none;border:0;padding:0" onclick={() => (selected = r.id)} title="scan #{r.id} · {when(r.started_at)}">
          <span style="flex:1;min-height:0;display:flex;flex-direction:column-reverse;border-radius:3px;overflow:hidden;outline:{selected === r.id ? '1px solid var(--acc)' : 'none'};outline-offset:2px">
            <span style="height:{h(r.counts.critical)};min-height:{r.counts.critical ? 2 : 0}px;background:var(--bar-crit)"></span><span style="height:{h(r.counts.high)};background:var(--bar-high)"></span><span style="height:{h(r.counts.medium)};background:var(--bar-med)"></span><span style="height:{h(r.counts.low + r.counts.info)};background:var(--bar-low)"></span>
          </span>
          <span class="mono" style="font-size:10px;color:{selected === r.id ? 'var(--acc-text)' : 'var(--mute)'}">#{r.id}</span>
        </button>
      {/each}
    </div>
  </section>
{/if}

<div class="split">
  <section class="pane grow scroll" aria-label="Runs">
    <table class="tbl" style="font-size:12px">
      <thead><tr><th>#</th><th>Started</th><th>Type</th><th>Sites</th><th>Took</th><th>C / H / M / L</th><th>New</th><th>Fixed</th><th>Worse</th><th>Not re-checked</th><th>Unreachable</th></tr></thead>
      <tbody>
        {#each shown as r (r.id)}
          <tr class="click" class:sel={selected === r.id} onclick={() => (selected = r.id)}>
            <td class="mono t-dim">{r.id}</td>
            <td class="nw">{when(r.started_at)}</td>
            <td class={r.mode === 'audit' ? 't-info' : r.mode === 'active' ? 't-acc' : ''}>{r.mode}</td>
            <td class="t-dim">{r.host_count}</td>
            <td class="mono t-dim">{duration(r.started_at, r.finished_at)}</td>
            <td class="mono nw"><span class="t-bad">{r.counts.critical}</span> / <span class="t-acc">{r.counts.high}</span> / <span class="t-warn">{r.counts.medium}</span> / <span class="t-info">{r.counts.low}</span></td>
            <td class="mono t-bad">{r.new ? `+${r.new}` : '0'}</td>
            <td class="mono t-good">{r.resolved ? `−${r.resolved}` : '0'}</td>
            <td class="mono t-acc">{r.escalated || ''}</td>
            <td class="mono t-dim">{r.unverified || ''}</td>
            <td class="mono t-warn">{r.unreachable || ''}</td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if !shown.length}<div class="empty">No runs in this range.</div>{/if}
  </section>

  <aside class="pane inspector" aria-label="What changed">
    {#if sel && diff}
      <div class="ph" style="min-height:48px"><h2>Run #{sel.id} · what changed</h2>
        <button class="btn" onclick={() => api.openReport(sel!.id).then((p) => app.say(`opened ${p}`)).catch((e) => app.say(String(e)))}>Open report</button></div>
      <div class="stats" style="grid-template-columns:repeat(4,minmax(0,1fr))">
        <div class="stat"><div class="v t-bad" style="font-size:18px">+{sel.new}</div><div class="s">new</div></div>
        <div class="stat"><div class="v t-good" style="font-size:18px">−{sel.resolved}</div><div class="s">fixed</div></div>
        <div class="stat"><div class="v t-acc" style="font-size:18px">{sel.escalated}</div><div class="s">worse</div></div>
        <div class="stat"><div class="v t-dim" style="font-size:18px">{sel.unverified}</div><div class="s">not re-checked</div></div>
      </div>
      <div style="flex:1;overflow:auto">
        {#each diff.hosts as hd (hd.host)}
          <div style="border-bottom:1px solid var(--line)">
            <div style="display:flex;justify-content:space-between;gap:8px;padding:8px 16px;background:var(--surface);font-size:12px">
              <button class="mono" style="background:none;border:0;padding:0;color:var(--fg)" onclick={() => app.openSite(hd.host)}>{hd.host.startsWith('deps:') ? hd.host.slice(5) : hd.host}</button>
              <span class={!hd.assessed ? 't-warn' : 't-mute'}>{!hd.assessed ? 'not assessed: nothing marked fixed' : hd.first_scan ? 'first scan (baseline)' : `${hd.still_open} still open${hd.unverified ? ` · ${hd.unverified} not re-checked` : ''}`}</span>
            </div>
            {#each hd.new as f (f.key)}<div style="display:flex;gap:8px;align-items:baseline;padding:7px 16px;border-top:1px solid var(--line2)"><b class="t-bad" style="width:12px">+</b><Sev sev={f.severity} kev={f.kev} /><span style="flex:1">{f.title}<span class="sub mono">{f.endpoint}</span></span></div>{/each}
            {#each hd.escalated as e (e.row.key)}<div style="display:flex;gap:8px;align-items:baseline;padding:7px 16px;border-top:1px solid var(--line2)"><b class="t-acc" style="width:12px">↑</b><Sev sev={e.row.severity} kev={e.row.kev} /><span style="flex:1">{e.row.title}<span class="sub">was {e.from}{e.became_kev ? ', now known-exploited' : ''}</span></span></div>{/each}
            {#each hd.resolved as f (f.key)}<div style="display:flex;gap:8px;align-items:baseline;padding:7px 16px;border-top:1px solid var(--line2)"><b class="t-good" style="width:12px">−</b><Sev sev={f.severity} /><span style="flex:1;text-decoration:line-through;color:var(--mute)">{f.title}<span class="sub mono" style="text-decoration:none">{f.endpoint}</span></span></div>{/each}
          </div>
        {/each}
        {#if !diff.hosts.length}<div class="empty">Nothing changed.</div>{/if}
      </div>
    {:else}<div class="empty">Select a run to see what changed.</div>{/if}
  </aside>
</div>
