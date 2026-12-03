<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { pct } from '../lib/format';
  import type { KevEntryRow, KevFeed } from '../lib/types';

  let feed = $state<KevFeed | null>(null);
  let error = $state<string | null>(null);
  let busy = $state(false);
  let q = $state('');
  let selected = $state<string | null>(null);

  $effect(() => { app.version; api.kevFeed().then((v) => { feed = v; error = null; }).catch((e) => (error = String(e))); });
  async function sync() {
    busy = true;
    try { app.say(await api.kevSync()); app.version++; } catch (e) { app.say(String(e)); } finally { busy = false; }
  }
  const label = (e: KevEntryRow) => (e.product.toLowerCase().startsWith(e.vendor.toLowerCase()) ? e.product : `${e.vendor} · ${e.product}`);
  const mine = $derived(feed?.entries.filter((e) => e.affects_you) ?? []);
  const rest = $derived((feed?.entries.filter((e) => !e.affects_you) ?? []).filter((e) => !q.trim() || `${e.cve} ${e.vendor} ${e.product} ${e.name}`.toLowerCase().includes(q.trim().toLowerCase())));
  const sel = $derived(feed?.entries.find((e) => e.cve === selected) ?? rest[0] ?? null);
</script>

<div class="top">
  <h1>KEV feed</h1>
  <span class="meta">{feed ? `CISA known exploited vulnerabilities · ${feed.total.toLocaleString()} entries · ${feed.match_count} affect you` : ''}</span>
  <div class="right">
    <label class="field" style="width:260px"><input type="text" bind:value={q} placeholder="Vendor, product or CVE" aria-label="Filter catalog" /></label>
    <button class="btn" onclick={sync} disabled={busy}>{busy ? 'Syncing…' : 'Sync now'}</button>
  </div>
</div>

{#if error}<div class="empty err">✖ {error}</div>{/if}
{#if feed && !feed.synced}<div class="empty" style="padding:24px 16px">The catalog is empty. <b>Sync now</b> downloads it from CISA (a public feed; nothing about you is sent).</div>{/if}

{#if mine.length}
  <section aria-labelledby="mine" style="border-bottom:1px solid var(--alert-line);background:var(--alert-bg)">
    <div class="ph" style="border-color:var(--alert-line)"><h2 id="mine" style="color:var(--alert-fg)">Affects you · {mine.length}</h2><span class="hint" style="color:var(--alert-sub)">fix these first, soonest due date on top</span></div>
    <div class="scroll">
      <table class="tbl">
        <thead><tr><th style="background:transparent">CVE</th><th style="background:transparent">Vulnerability</th><th style="background:transparent">Where</th><th style="background:transparent">You run</th><th style="background:transparent">Fix</th><th style="background:transparent">EPSS</th><th style="background:transparent">Ransomware</th><th style="background:transparent">Due</th></tr></thead>
        <tbody>
          {#each mine as e (e.cve)}
            {#each e.matches as m, i (m.location + i)}
              <tr class="click" onclick={() => (m.kind === 'host' ? app.openSite(m.location, 'findings') : app.go('packages'))}>
                <td class="mono nw" style="color:var(--alert-fg);border-color:var(--alert-line)">{e.cve}</td>
                <td style="font-weight:500;border-color:var(--alert-line)">{e.name}</td>
                <td class="mono" style="font-size:12px;border-color:var(--alert-line)">{m.location}</td>
                <td class="mono" style="font-size:12px;border-color:var(--alert-line)">{m.subject}</td>
                <td class="mono t-good" style="font-size:12px;border-color:var(--alert-line)">{m.fixed_version ?? 'see vendor'}</td>
                <td style="border-color:var(--alert-line)">{pct(m.epss)}</td>
                <td style="border-color:var(--alert-line)" class={e.ransomware ? 't-bad' : 't-mute'}>{e.ransomware ? 'known use' : 'unknown'}</td>
                <td class="nw" style="font-weight:600;color:var(--alert-fg);border-color:var(--alert-line)">{e.due_date ?? '–'}</td>
              </tr>
            {/each}
          {/each}
        </tbody>
      </table>
    </div>
  </section>
{:else if feed?.synced}
  <div class="sect t-good">✓ Nothing you run is on the known-exploited list.</div>
{/if}

{#if feed?.synced}
  <div class="split">
    <section class="pane grow scroll" aria-label="Catalog">
      <table class="tbl">
        <thead><tr><th>CVE</th><th>Vendor · product</th><th>Vulnerability</th><th>Added</th><th>Due</th></tr></thead>
        <tbody>
          {#each rest as e (e.cve)}
            <tr class="click" class:sel={sel?.cve === e.cve} onclick={() => (selected = e.cve)}>
              <td class="mono nw">{e.cve}{#if e.ransomware}<span class="t-bad" title="known ransomware use"> ☠</span>{/if}</td>
              <td>{label(e)}</td>
              <td class="t-dim">{e.name}</td>
              <td class="t-dim nw">{e.date_added ?? '–'}</td>
              <td class="t-dim nw">{e.due_date ?? '–'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !rest.length}<div class="empty">No entry matches.</div>{/if}
    </section>
    <aside class="pane inspector" aria-label="Entry">
      {#if sel}
        <div class="sect"><span class="mono t-dim">{sel.cve}</span><h2 style="margin:0;font-size:15px">{sel.name}</h2></div>
        <div class="sect"><dl class="kv">
          <dt>Product</dt><dd>{label(sel)}</dd>
          <dt>Added</dt><dd>{sel.date_added ?? '–'}</dd>
          <dt>Due</dt><dd>{sel.due_date ?? '–'} <span class="t-mute">(US federal deadline)</span></dd>
          <dt>Ransomware</dt><dd class={sel.ransomware ? 't-bad' : ''}>{sel.ransomware ? 'known use' : 'unknown'}</dd>
          <dt>Affects you</dt><dd class={sel.affects_you ? 't-bad' : 't-good'}>{sel.affects_you ? 'yes' : 'no: nothing you run matches'}</dd>
        </dl></div>
        <div class="sect"><span class="lbl">Description</span><div style="line-height:1.6">{sel.description}</div></div>
        <div class="sect"><span class="lbl">Required action</span><div style="line-height:1.6">{sel.required_action}</div></div>
      {:else}<div class="empty">Select an entry.</div>{/if}
    </aside>
  </div>
{/if}
