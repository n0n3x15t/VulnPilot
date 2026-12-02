<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { pct } from '../lib/format';
  import type { KevFeed } from '../lib/types';
  import Cmd from '../components/Cmd.svelte';
  import Pane from '../components/Pane.svelte';
  import Empty from '../components/Empty.svelte';

  let feed = $state<KevFeed | null>(null);
  let error = $state<string | null>(null);
  let busy = $state(false);

  $effect(() => { app.version; api.kevFeed().then((v) => { feed = v; error = null; }).catch((e) => (error = String(e))); });

  async function sync() {
    busy = true;
    try { app.say(await api.kevSync()); app.version++; } catch (e) { app.say(String(e)); } finally { busy = false; }
  }
  const mine = $derived(feed?.entries.filter((e) => e.affects_you) ?? []);
  const rest = $derived(feed?.entries.filter((e) => !e.affects_you) ?? []);
</script>

<Cmd text="vulnpilot-cli kev list" />

<div class="chips">
  <button class="btn" onclick={sync} disabled={busy}>{busy ? 'syncing…' : '⟳ sync CISA KEV'}</button>
  {#if feed}<span class="hint">{feed.total.toLocaleString()} known-exploited CVEs · {feed.match_count} match what you run</span>{/if}
</div>

{#if error}<Empty text={error} error />{/if}
{#if feed && !feed.synced}<Empty text="the catalog is empty. Sync it (uses only CISA's public feed)." />{/if}

{#if mine.length}
  <Pane title="FIX ASAP · affects you · {mine.length}" alarm>
    {#each mine as e, i (e.cve)}
      <div class="ln" style="animation-delay:{i * 90}ms;padding:8px 0;border-bottom:1px solid var(--line)">
        <div><span class="r alarm" style="font-weight:700">{e.cve}</span> {e.name}{#if e.ransomware} <span class="r">· ransomware use</span>{/if}</div>
        <div class="hint">{e.product.toLowerCase().startsWith(e.vendor.toLowerCase()) ? e.product : `${e.vendor} ${e.product}`} · due {e.due_date ?? '?'} · {e.required_action}</div>
        {#each e.matches as m}
          <div style="font-size:13px">&nbsp;&nbsp;→ <span class="g">{m.subject}</span> <span class="dim">{m.location}</span>{#if m.fixed_version} · fix: <span class="g">{m.fixed_version}</span>{/if} <span class="dim">· EPSS {pct(m.epss)}</span></div>
        {/each}
      </div>
    {/each}
  </Pane>
{:else if feed?.synced}
  <div class="ln g">✓ nothing you run is on the known-exploited list.</div>
{/if}

{#if rest.length}
  <Pane title="RECENTLY ADDED · not affecting you">
    <table class="t">
      <thead><tr><th>CVE</th><th>PRODUCT</th><th>ADDED</th><th>DUE</th></tr></thead>
      <tbody>
        {#each rest as e (e.cve)}
          <tr><td>{e.cve}{#if e.ransomware} <span class="r">☠</span>{/if}</td><td>{e.product.toLowerCase().startsWith(e.vendor.toLowerCase()) ? e.product : `${e.vendor} ${e.product}`}<span class="dim" style="display:block;font-size:12px">{e.name}</span></td><td class="dim nw">{e.date_added ?? '–'}</td><td class="dim nw">{e.due_date ?? '–'}</td></tr>
        {/each}
      </tbody>
    </table>
  </Pane>
{/if}
