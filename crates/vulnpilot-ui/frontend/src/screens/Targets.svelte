<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { when } from '../lib/format';
  import type { OwnershipInfo, ScopeState, TargetRow } from '../lib/types';

  let rows = $state<TargetRow[]>([]);
  let scope = $state<ScopeState | null>(null);
  let error = $state<string | null>(null);
  let pathInput = $state('');
  let selected = $state<string | null>(null);
  let info = $state<OwnershipInfo | null>(null);
  let verdict = $state<string | null>(null);
  let checking = $state(false);

  async function load() {
    try {
      scope = await api.scopeState();
      rows = scope.error ? [] : await api.targets();
      error = null;
      if (!selected || !rows.some((r) => r.host === selected)) selected = (app.site !== 'all' && rows.some((r) => r.host === app.site)) ? app.site : rows[0]?.host ?? null;
    } catch (e) { error = String(e); }
  }
  $effect(() => { app.version; load(); });
  const sel = $derived(rows.find((r) => r.host === selected) ?? null);
  $effect(() => {
    const h = sel?.host;
    info = null; verdict = null;
    if (h && sel?.ownership !== 'not required') api.ownershipInfo(h).then((i) => (info = i)).catch(() => {});
  });

  async function savePath() { try { scope = await api.setScopePath(pathInput); app.version++; } catch (e) { app.say(String(e)); } }
  async function check() {
    if (!sel) return;
    checking = true; verdict = 'checking DNS…';
    try { verdict = await api.checkOwnership(sel.host); } catch (e) { verdict = String(e); } finally { checking = false; }
  }
  const own = (r: TargetRow) => r.ownership === 'not required' ? ['t-mute', 'n/a'] : r.ownership === 'no token yet' ? ['t-warn', 'unproven'] : ['t-good', 'token'];
  const reach = (r: TargetRow) => r.reachable === null ? ['t-mute', 'not scanned'] : r.reachable ? ['t-good', 'reachable'] : ['t-bad', 'unreachable'];
  const torBlocks = (r: TargetRow) => !!app.tor?.enabled && (r.exposure === 'internal' || /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)|\.local$|\.internal$/.test(r.host.split(':')[0]));
  const copy = (s: string) => navigator.clipboard?.writeText(s).then(() => app.say('copied')).catch(() => {});
  function onKey(e: KeyboardEvent) {
    const d = e.key === 'ArrowDown' || e.key === 'j' ? 1 : e.key === 'ArrowUp' || e.key === 'k' ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const i = rows.findIndex((r) => r.host === selected);
    selected = rows[Math.max(0, Math.min(rows.length - 1, i + d))]?.host ?? selected;
  }
</script>

<div class="fill">
  <div class="top">
    <h1>targets<span class="dim">· the only sites VulnPilot will ever contact</span></h1>
    {#if scope && !scope.error}<span class="tag">{scope.path}</span>{/if}
    <div class="right"><button class="btn primary" onclick={() => (app.addOpen = true)}>+ add site</button></div>
  </div>

  {#if error}<div class="empty err">✖ {error}</div>{/if}

  {#if scope?.error}
    <div class="sect">
      <div class="err">✖ {scope.error}</div>
      {#if scope.searched.length}<div class="t-mute" style="font-size:13.5px">Looked in: {scope.searched.join(' · ')}</div>{/if}
      <div class="chips" style="margin-top:6px">
        <span class="field" style="flex:1 1 320px"><input type="text" placeholder="/path/to/scope.yaml" bind:value={pathInput} aria-label="Path to scope.yaml" /></span>
        <button class="btn" onclick={savePath} disabled={!pathInput.trim()}>use this file</button>
        <span class="t-mute">or</span>
        <button class="btn primary" onclick={() => (app.addOpen = true)}>add a site (creates one)</button>
      </div>
    </div>
  {:else if scope}
    <div class="stats">
      <div class="stat"><div class="k">Websites</div><div class="v">{rows.length}</div></div>
      <div class="stat"><div class="k">Rate limit</div><div class="v">{scope.rate_limit_per_sec}/s</div></div>
      <div class="stat"><div class="k">Per host</div><div class="v">{scope.max_concurrency} at once</div></div>
      <div class="stat"><div class="k">Ownership proof</div><div class="v {scope.require_ownership_proof ? 't-good' : 't-warn'}">{scope.require_ownership_proof ? 'required' : 'off'}</div></div>
      <div class="stat"><div class="k">Traffic</div><div class="v {app.tor?.enabled ? 't-good' : ''}">{app.tor?.enabled ? 'via Tor' : 'direct'}</div></div>
    </div>

    <div class="scroll tblzone" role="grid" tabindex="0" aria-label="Websites (j/k or arrows move)" onkeydown={onKey}>
      <table class="tbl fixed">
        <colgroup><col /><col style="width:112px" /><col style="width:108px" /><col style="width:100px" /><col style="width:96px" /><col style="width:120px" /><col style="width:120px" /><col style="width:130px" /></colgroup>
        <thead><tr><th>website</th><th>ownership</th><th>exposure</th><th>data</th><th>active</th><th>reach</th><th>open</th><th>last scan</th></tr></thead>
        <tbody>
          {#each rows as r (r.host)}
            <tr class="click" class:sel={selected === r.host} onclick={() => (selected = r.host)}>
              <td class="k ell">{r.scheme}://{r.host}</td>
              <td class={own(r)[0]}>{own(r)[1]}</td>
              <td class="t-dim">{r.exposure}</td>
              <td class="t-dim">{r.data_sensitivity}</td>
              <td class={r.active_ok ? 't-acc' : 't-mute'}>{r.active_ok ? 'allowed' : '–'}</td>
              <td class={torBlocks(r) ? 't-warn' : reach(r)[0]}>{torBlocks(r) ? 'not over Tor' : reach(r)[1]}</td>
              <td>{#if r.open_critical}<span class="cc">{r.open_critical}c </span>{/if}{#if r.open_high}<span class="chg">{r.open_high}h </span>{/if}<span class="t-dim">{r.open_total || '–'}</span></td>
              <td class="t-dim nw">{when(r.last_scan_at)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !rows.length}<div class="empty">No websites in scope yet. Press <kbd>n</kbd> to add one.</div>{/if}
    </div>

    <section class="dock" aria-label="Selected website">
      {#if sel}
        <div class="dcol">
          <h2 class="dtitle">{sel.host}</h2>
          {#if sel.ownership === 'no token yet' && scope.require_ownership_proof}<div class="t-warn" style="font-size:13.5px">Scans and recon skip this site until ownership is proven.</div>{/if}
          <dl class="kv">
            <dt>scheme</dt><dd>{sel.scheme}</dd>
            <dt>exposure</dt><dd>{sel.exposure}</dd>
            <dt>data</dt><dd>{sel.data_sensitivity} sensitivity</dd>
            <dt>active checks</dt><dd>{sel.active_ok ? 'allowed when turned on for a scan' : 'never (passive only)'}</dd>
            <dt>open</dt><dd>{sel.open_total}</dd>
            <dt>last scan</dt><dd>{when(sel.last_scan_at)}</dd>
          </dl>
          <span class="t-mute" style="font-size:12.5px">Change these in the scope file; it is re-read on every scan.</span>
        </div>
        <div class="dcol">
          {#if info}
            <span class="lbl">ownership proof · DNS TXT record</span>
            <span class="t-mute" style="font-size:12.5px">name</span><pre class="code">{info.record_name}</pre>
            <span class="t-mute" style="font-size:12.5px">or, at the parent domain</span><pre class="code">{info.alt_record_name}</pre>
            <span class="t-mute" style="font-size:12.5px">value</span><pre class="code t-acc">{info.txt_value}</pre>
          {:else}
            <span class="lbl">ownership proof</span>
            <div class="t-mute">Not required for this site.</div>
          {/if}
        </div>
        <div class="dcol">
          <span class="lbl">actions</span>
          <div class="chips">
            {#if info}<button class="btn" onclick={() => copy(info!.txt_value)}>copy value</button><button class="btn" onclick={check} disabled={checking}>check DNS now</button>{/if}
          </div>
          {#if verdict}<div class={verdict.startsWith('verified') ? 't-good' : 't-warn'} style="font-size:13.5px">{verdict}</div>{/if}
          <div class="chips" style="margin-top:auto">
            <button class="btn" onclick={() => app.openSite(sel!.host, 'findings')}>findings</button>
            <button class="btn" onclick={() => app.openSite(sel!.host, 'recon')}>recon</button>
            <button class="btn primary" onclick={() => app.start({ hosts: [sel!.host], active: false, nuclei: true })} disabled={app.running}>▶ scan</button>
          </div>
        </div>
      {:else}<div class="empty">select a website</div>{/if}
    </section>
  {/if}
</div>
