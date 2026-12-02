<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { spark, when } from '../lib/format';
  import type { Overview } from '../lib/types';
  import Cmd from '../components/Cmd.svelte';
  import Pane from '../components/Pane.svelte';
  import Empty from '../components/Empty.svelte';
  import FindingList from '../components/FindingList.svelte';

  let o = $state<Overview | null>(null);
  let error = $state<string | null>(null);

  $effect(() => {
    app.version;
    api.overview().then((v) => { o = v; error = null; }).catch((e) => (error = String(e)));
  });

  const sevRows = $derived(o ? ([
    ['critical', 'r', o.counts.critical], ['high', 'a', o.counts.high], ['medium', 'y', o.counts.medium],
    ['low', 'b', o.counts.low], ['info', 'dim', o.counts.info],
  ] as const) : []);
  const maxCount = $derived(Math.max(1, ...sevRows.map((r) => r[2])));
</script>

<Cmd text="vulnpilot-cli kev check --scope all" />

{#if error}
  <Empty text={error} error />
{:else if !o}
  <Empty text="loading…" />
{:else}
  {#if o.kev_matches.length}
    <div style="display:flex;flex-direction:column;gap:6px">
      <div class="ln r alarm" style="font-weight:700;font-size:18px;animation-delay:.3s">✖ {o.kev_matches.length} exploited-in-the-wild {o.kev_matches.length === 1 ? 'vulnerability affects' : 'vulnerabilities affect'} what you run</div>
      {#each o.kev_matches as m, i (m.cve + m.location)}
        <div class="ln" style="animation-delay:{0.5 + i * 0.15}s;white-space:pre-wrap">&nbsp;&nbsp;<span class="r">{m.cve}</span>&nbsp;&nbsp;{m.subject}&nbsp;&nbsp;<span class="dim">→ {m.location}</span></div>
      {/each}
    </div>
  {:else if o.kev_catalog_size === 0}
    <div class="ln dim">› the CISA KEV catalog has not been synced yet. Open <button class="link" onclick={() => app.go('kev')}>6 kev</button> and sync it.</div>
  {:else}
    <div class="ln g">✓ none of {o.kev_catalog_size.toLocaleString()} known-exploited CVEs match what you run</div>
  {/if}

  <div class="row">
    <Pane title="OPEN FINDINGS · {o.total_open}" delay={200}>
      <div class="grid-sev">
        {#each sevRows as [name, cls, n], i (name)}
          <span class={cls}>{name}</span>
          <span class={cls} style="display:block"><span class="bar" style="width:{Math.max(n ? 4 : 0, (n / maxCount) * 100)}%;animation-delay:{0.3 + i * 0.1}s"></span></span>
          <span class="num">{n}</span>
        {/each}
      </div>
    </Pane>
    <Pane title={o.last_scan ? `SCAN #${o.last_scan.id} · ${when(o.last_scan.started_at)}` : 'LAST SCAN'} delay={300} grow="1 1 300px">
      {#if o.last_scan}
        <div class="kv"><span class="dim">new</span><span class="r">+{o.last_scan.new}</span></div>
        <div class="kv"><span class="dim">resolved</span><span class="g">−{o.last_scan.resolved}</span></div>
        <div class="kv"><span class="dim">escalated</span><span class="a">{o.last_scan.escalated}</span></div>
        <div class="kv"><span class="dim">hosts</span><span>{o.last_scan.host_count}{o.last_scan.unreachable ? ` · ${o.last_scan.unreachable} unreachable` : ''}</span></div>
        <div class="kv"><span class="dim">mode</span><span>{o.last_scan.mode}</span></div>
        <div class="dim" style="margin-top:6px;letter-spacing:.1em">crit+high {spark(o.trend.map((t) => t.critical_high))}</div>
      {:else}
        <Empty text="no scan yet. Press s to start one." />
      {/if}
    </Pane>
  </div>

  <Pane title="FIX FIRST · ranked" delay={450}>
    {#if o.top.length}<FindingList rows={o.top} />{:else}<Empty text="nothing open. Nice." />{/if}
  </Pane>

  <div class="ln hint" style="animation-delay:.9s">press <span class="g">n</span> to add a site · <span class="g">s</span> to scan · <span class="g">1–8</span> to switch screens · <span class="g">/</span> to search findings · <span class="g">t</span> themes · <span class="g">o</span> Tor mode</div>
{/if}
