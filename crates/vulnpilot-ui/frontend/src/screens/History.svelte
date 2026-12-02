<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { score, when } from '../lib/format';
  import type { DiffView, HistoryRow } from '../lib/types';
  import Cmd from '../components/Cmd.svelte';
  import Pane from '../components/Pane.svelte';
  import Empty from '../components/Empty.svelte';
  import Sev from '../components/Sev.svelte';

  let rows = $state<HistoryRow[]>([]);
  let error = $state<string | null>(null);
  let selected = $state<number | null>(null);
  let diff = $state<DiffView | null>(null);

  $effect(() => { app.version; api.history().then((v) => { rows = v; error = null; }).catch((e) => (error = String(e))); });
  $effect(() => {
    if (selected === null) { diff = null; return; }
    api.scanDiff(selected).then((d) => (diff = d)).catch((e) => app.say(String(e)));
  });
</script>

<Cmd text="vulnpilot-cli history" />

{#if error}<Empty text={error} error />{/if}

<div class="split">
  <Pane title="SCANS · {rows.length}">
    {#if !rows.length}<Empty text="no scans yet" />{:else}
      <table class="t">
        <thead><tr><th>#</th><th>WHEN</th><th>MODE</th><th>C/H/M/L</th><th>NEW</th><th>FIXED</th></tr></thead>
        <tbody>
          {#each rows as r (r.id)}
            <tr class="click" class:sel={selected === r.id} onclick={() => (selected = r.id)}>
              <td class="dim">{r.id}</td>
              <td class="nw">{when(r.started_at)}</td>
              <td class="nw">{r.mode}</td>
              <td class="nw"><span class="r">{r.counts.critical}</span>/<span class="a">{r.counts.high}</span>/<span class="y">{r.counts.medium}</span>/<span class="b">{r.counts.low}</span></td>
              <td class="r">+{r.new}</td>
              <td class="g">−{r.resolved}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </Pane>

  <Pane title={diff ? `WHAT CHANGED · scan #${diff.scan_id}` : 'WHAT CHANGED · select a scan'} grow="1 1 320px">
    {#if diff}
      <div class="chips" style="margin-bottom:8px"><button class="btn" onclick={() => api.openReport(diff!.scan_id).then((p) => app.say(`opened ${p}`)).catch((e) => app.say(String(e)))}>open HTML report</button></div>
      {#each diff.hosts as h (h.host)}
        <div style="margin-top:10px"><span class="g">{h.host}</span>
          {#if h.first_scan}<span class="hint"> · first scan: no baseline</span>{/if}
          {#if !h.assessed}<span class="a"> · not assessed this time (nothing is marked fixed)</span>{/if}
        </div>
        {#each h.new as f (f.key)}<div class="ln"><span class="r">+</span> <Sev sev={f.severity} kev={f.kev} /> {f.title} <span class="dim">{f.endpoint}</span></div>{/each}
        {#each h.escalated as e (e.row.key)}<div class="ln"><span class="a">↑</span> <Sev sev={e.row.severity} kev={e.row.kev} /> {e.row.title} <span class="dim">was {e.from}{e.became_kev ? ', now KEV' : ''} · score {score(e.row.score)}</span></div>{/each}
        {#each h.resolved as f (f.key)}<div class="ln"><span class="g">−</span> <span class="dim" style="text-decoration:line-through">{f.title}</span></div>{/each}
        <div class="hint">{h.still_open} still open{h.unverified ? ` · ${h.unverified} not re-checked` : ''}</div>
      {/each}
    {:else}
      <Empty text="pick a scan to see new, escalated and resolved findings." />
    {/if}
  </Pane>
</div>
