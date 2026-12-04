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
  const hostName = (x: string) => (x.startsWith('deps:') ? x.slice(5) : x);
  const added = $derived(diff?.hosts.flatMap((hd) => hd.new.map((f) => ({ host: hd.host, f }))) ?? []);
  const worse = $derived(diff?.hosts.flatMap((hd) => hd.escalated.map((e) => ({ host: hd.host, e }))) ?? []);
  const fixed = $derived(diff?.hosts.flatMap((hd) => hd.resolved.map((f) => ({ host: hd.host, f }))) ?? []);
  const notes = $derived(diff?.hosts.filter((hd) => !hd.assessed || hd.first_scan || hd.unverified) ?? []);
  function onKey(e: KeyboardEvent) {
    const d = e.key === 'ArrowDown' || e.key === 'j' ? 1 : e.key === 'ArrowUp' || e.key === 'k' ? -1 : 0;
    if (!d || !shown.length) return;
    e.preventDefault();
    const i = shown.findIndex((r) => r.id === selected);
    selected = shown[Math.max(0, Math.min(shown.length - 1, i + d))].id;
  }
</script>

<div class="fill">
  <div class="top">
    <h1>history<span class="dim">· {rows.length} runs · {rows.filter((r) => r.mode !== 'audit').length} scans · {rows.filter((r) => r.mode === 'audit').length} audits</span></h1>
    <div class="right">
      <div class="seg" role="group" aria-label="Kind">{#each [['all', 'all'], ['scans', 'scans'], ['audits', 'audits']] as [k, l] (k)}<button class:on={kind === k} aria-pressed={kind === k} onclick={() => (kind = k as typeof kind)}>{l}</button>{/each}</div>
      <div class="seg" role="group" aria-label="Range">{#each [['7', '7d'], ['30', '30d'], ['all', 'all']] as [k, l] (k)}<button class:on={range === k} aria-pressed={range === k} onclick={() => (range = k as typeof range)}>{l}</button>{/each}</div>
    </div>
  </div>
  {#if error}<div class="empty err">✖ {error}</div>{/if}

  {#if chart.length}
    <section aria-labelledby="tl" style="flex:none;padding:9px 18px 8px;border-bottom:1px solid var(--line);background:var(--bg2)">
      <div style="display:flex;flex-wrap:wrap;gap:14px;align-items:baseline;margin-bottom:7px;font-size:12.5px">
        <h2 id="tl" style="margin:0;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.09em;color:var(--mute)">Open findings after each scan</h2>
        <span class="t-dim"><span class="dot" style="background:var(--bar-crit)"></span> critical · <span class="dot" style="background:var(--bar-high)"></span> high · <span class="dot" style="background:var(--bar-med)"></span> medium · <span class="dot" style="background:var(--bar-low)"></span> low/info</span>
      </div>
      <div style="display:flex;align-items:flex-end;gap:5px;height:84px" aria-hidden="true">
        {#each chart as r (r.id)}
          <button style="flex:1;height:100%;display:flex;flex-direction:column;justify-content:flex-end;gap:3px;background:none;border:0;padding:0" onclick={() => (selected = r.id)} title="scan #{r.id} · {when(r.started_at)}">
            <span style="flex:1;min-height:0;display:flex;flex-direction:column-reverse;border-radius:3px;overflow:hidden;outline:{selected === r.id ? '1px solid var(--acc)' : 'none'};outline-offset:2px">
              <span style="height:{h(r.counts.critical)};min-height:{r.counts.critical ? 2 : 0}px;background:var(--bar-crit)"></span><span style="height:{h(r.counts.high)};background:var(--bar-high)"></span><span style="height:{h(r.counts.medium)};background:var(--bar-med)"></span><span style="height:{h(r.counts.low + r.counts.info)};background:var(--bar-low)"></span>
            </span>
            <span style="font-size:10.5px;color:{selected === r.id ? 'var(--acc-text)' : 'var(--mute)'}">#{r.id}</span>
          </button>
        {/each}
      </div>
    </section>
  {/if}

  <div class="scroll tblzone" role="grid" tabindex="0" aria-label="Runs (j/k or arrows move)" onkeydown={onKey}>
    <table class="tbl fixed">
      <colgroup><col style="width:52px" /><col style="width:130px" /><col style="width:72px" /><col style="width:56px" /><col style="width:72px" /><col /><col style="width:64px" /><col style="width:64px" /><col style="width:64px" /><col style="width:104px" /><col style="width:98px" /></colgroup>
      <thead><tr><th>#</th><th>started</th><th>type</th><th>sites</th><th>took</th><th>c / h / m / l</th><th class="num">new</th><th class="num">fixed</th><th class="num">worse</th><th class="num">not re-chk</th><th class="num">unreachable</th></tr></thead>
      <tbody>
        {#each shown as r (r.id)}
          <tr class="click" class:sel={selected === r.id} onclick={() => (selected = r.id)}>
            <td class="t-dim">{r.id}</td>
            <td class="nw">{when(r.started_at)}</td>
            <td class={r.mode === 'audit' ? 't-info' : r.mode === 'active' ? 't-acc' : ''}>{r.mode}</td>
            <td class="t-dim">{r.host_count}</td>
            <td class="t-dim">{duration(r.started_at, r.finished_at)}</td>
            <td class="nw"><span class="cc">{r.counts.critical}</span> / <span class="chg">{r.counts.high}</span> / <span class="cm">{r.counts.medium}</span> / <span class="cl">{r.counts.low}</span></td>
            <td class="num t-bad">{r.new ? `+${r.new}` : '0'}</td>
            <td class="num t-good">{r.resolved ? `−${r.resolved}` : '0'}</td>
            <td class="num t-acc">{r.escalated || ''}</td>
            <td class="num t-dim">{r.unverified || ''}</td>
            <td class="num t-warn">{r.unreachable || ''}</td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if !shown.length}<div class="empty">No runs in this range.</div>{/if}
  </div>

  <section class="dock" aria-label="What changed">
    {#if sel && diff}
      <div class="dcol">
        <div class="dhead"><h2 class="dtitle">run #{sel.id} · what changed</h2></div>
        <div class="chips"><span class="t-bad">+{sel.new} new</span><span class="t-good">−{sel.resolved} fixed</span><span class="t-acc">{sel.escalated} worse</span><span class="t-dim">{sel.unverified} not re-checked</span></div>
        {#each notes as hd (hd.host)}<div class={!hd.assessed ? 't-warn' : 't-mute'} style="font-size:12.5px">· {hostName(hd.host)}: {!hd.assessed ? 'not assessed, nothing marked fixed' : hd.first_scan ? 'first scan (baseline)' : `${hd.unverified} not re-checked`}</div>{/each}
        <div class="chips" style="margin-top:auto"><button class="btn" onclick={() => api.openReport(sel!.id).then((p) => app.say(`opened ${p}`)).catch((e) => app.say(String(e)))}>open report</button></div>
      </div>
      <div class="dcol">
        <span class="lbl">new and worse · {added.length + worse.length}</span>
        {#each added as { host, f } (f.key)}<button class="line" onclick={() => app.openFinding(f.key, f.host)}><b class="t-bad">+</b><span class="lv"><Sev sev={f.severity} kev={f.kev} /></span><span class="id">{f.title}</span><span class="at">{hostName(host)}</span></button>{/each}
        {#each worse as { host, e } (e.row.key)}<button class="line" onclick={() => app.openFinding(e.row.key, e.row.host)}><b class="t-acc">↑</b><span class="lv"><Sev sev={e.row.severity} kev={e.row.kev} /></span><span class="id">{e.row.title}</span><span class="at">was {e.from}{e.became_kev ? ', now exploited' : ''} · {hostName(host)}</span></button>{/each}
        {#if !added.length && !worse.length}<div class="t-mute">nothing new</div>{/if}
      </div>
      <div class="dcol">
        <span class="lbl">fixed · {fixed.length}</span>
        {#each fixed as { host, f } (f.key)}<div class="line" style="cursor:default"><b class="t-good">−</b><span class="lv"><Sev sev={f.severity} /></span><span class="id t-mute" style="text-decoration:line-through">{f.title}</span><span class="at">{hostName(host)}</span></div>{/each}
        {#if !fixed.length}<div class="t-mute">nothing fixed</div>{/if}
      </div>
    {:else}<div class="empty">select a run to see what changed</div>{/if}
  </section>
</div>
