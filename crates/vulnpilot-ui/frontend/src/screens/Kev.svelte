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
  function onKey(e: KeyboardEvent) {
    const d = e.key === 'ArrowDown' || e.key === 'j' ? 1 : e.key === 'ArrowUp' || e.key === 'k' ? -1 : 0;
    if (!d || !rest.length) return;
    e.preventDefault();
    const i = rest.findIndex((r) => r.cve === sel?.cve);
    selected = rest[Math.max(0, Math.min(rest.length - 1, i + d))].cve;
  }
</script>

<div class="fill">
  <div class="top">
    <h1>kev<span class="dim">{feed ? `· CISA known exploited · ${feed.total.toLocaleString()} entries · ` : ''}{#if feed}<span class={feed.match_count ? 't-bad' : 't-good'}>{feed.match_count} affect you</span>{/if}</span></h1>
    <div class="right">
      <label class="field" style="width:240px"><input type="text" bind:value={q} placeholder="vendor, product or CVE" aria-label="Filter catalog" /></label>
      <button class="btn" onclick={sync} disabled={busy}>{busy ? 'syncing…' : '↻ sync'}</button>
    </div>
  </div>

  {#if error}<div class="empty err">✖ {error}</div>{/if}
  {#if feed && !feed.synced}<div class="empty" style="padding:24px 16px">The catalog is empty. <b>Sync</b> downloads it from CISA (a public feed; nothing about you is sent).</div>{/if}

  {#if mine.length}
    <section aria-labelledby="mine" style="flex:none;border-bottom:1px solid var(--alert-line);background:var(--alert-bg);max-height:38vh;overflow:auto">
      <div class="ph" style="border-color:var(--alert-line)"><h2 id="mine" style="color:var(--alert-fg)">Affects you <b style="color:var(--bad)">{mine.length}</b></h2><span class="hint" style="color:var(--alert-sub)">fix these first · soonest due date on top</span></div>
      <table class="tbl fixed">
        <colgroup><col style="width:130px" /><col /><col style="width:24%" /><col style="width:170px" /><col style="width:90px" /><col style="width:56px" /><col style="width:92px" /><col style="width:96px" /></colgroup>
        <thead><tr>{#each ['cve', 'vulnerability', 'where', 'you run', 'fix', 'epss', 'ransomware', 'due'] as h}<th style="background:transparent">{h}</th>{/each}</tr></thead>
        <tbody>
          {#each mine as e (e.cve)}
            {#each e.matches as m, i (m.location + i)}
              <tr class="click" onclick={() => (m.kind === 'host' ? app.openSite(m.location, 'findings') : app.go('packages'))}>
                <td class="ell" style="color:var(--alert-fg);border-color:var(--alert-line)">{e.cve}</td>
                <td class="ell k" style="border-color:var(--alert-line)" title={e.name}>{e.name}</td>
                <td class="ell" style="border-color:var(--alert-line)" title={m.location}>{m.location}</td>
                <td class="ell" style="border-color:var(--alert-line)" title={m.subject}>{m.subject}</td>
                <td class="ell t-good" style="border-color:var(--alert-line)">{m.fixed_version ?? 'see vendor'}</td>
                <td style="border-color:var(--alert-line)">{pct(m.epss)}</td>
                <td style="border-color:var(--alert-line)" class={e.ransomware ? 't-bad' : 't-mute'}>{e.ransomware ? 'known use' : 'unknown'}</td>
                <td class="nw" style="font-weight:700;color:var(--alert-fg);border-color:var(--alert-line)">{e.due_date ?? '–'}</td>
              </tr>
            {/each}
          {/each}
        </tbody>
      </table>
    </section>
  {:else if feed?.synced}
    <div class="sect t-good" style="flex:none">✓ Nothing you run is on the known-exploited list.</div>
  {/if}

  {#if feed?.synced}
    <div class="scroll tblzone" role="grid" tabindex="0" aria-label="Catalog (j/k or arrows move)" onkeydown={onKey}>
      <table class="tbl fixed">
        <colgroup><col style="width:150px" /><col style="width:24%" /><col /><col style="width:104px" /><col style="width:104px" /></colgroup>
        <thead><tr><th>cve</th><th>vendor · product</th><th>vulnerability</th><th>added</th><th>due</th></tr></thead>
        <tbody>
          {#each rest as e (e.cve)}
            <tr class="click" class:sel={sel?.cve === e.cve} onclick={() => (selected = e.cve)}>
              <td class="nw k">{e.cve}{#if e.ransomware}<span class="t-bad" title="known ransomware use"> ☠</span>{/if}</td>
              <td class="ell" title={label(e)}>{label(e)}</td>
              <td class="ell t-dim" title={e.name}>{e.name}</td>
              <td class="t-dim nw">{e.date_added ?? '–'}</td>
              <td class="t-dim nw">{e.due_date ?? '–'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !rest.length}<div class="empty">No entry matches.</div>{/if}
    </div>

    <section class="dock" aria-label="Entry">
      {#if sel}
        <div class="dcol">
          <span class="t-dim">{sel.cve}</span>
          <h2 class="dtitle">{sel.name}</h2>
          <dl class="kv">
            <dt>product</dt><dd>{label(sel)}</dd>
            <dt>added</dt><dd>{sel.date_added ?? '–'}</dd>
            <dt>due</dt><dd>{sel.due_date ?? '–'} <span class="t-mute">(US federal deadline)</span></dd>
            <dt>ransomware</dt><dd class={sel.ransomware ? 't-bad' : ''}>{sel.ransomware ? 'known use' : 'unknown'}</dd>
            <dt>affects you</dt><dd class={sel.affects_you ? 't-bad' : 't-good'}>{sel.affects_you ? 'yes' : 'no: nothing you run matches'}</dd>
          </dl>
        </div>
        <div class="dcol"><span class="lbl">description</span><div class="prose">{sel.description}</div></div>
        <div class="dcol"><span class="lbl">required action</span><div class="prose">{sel.required_action}</div></div>
      {:else}<div class="empty">select an entry</div>{/if}
    </section>
  {/if}
</div>
