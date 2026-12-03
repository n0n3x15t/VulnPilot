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
  const own = (r: TargetRow) => r.ownership === 'not required' ? ['', 'not required'] : r.ownership === 'no token yet' ? ['warn', 'not proven'] : ['good', 'token issued'];
  const reach = (r: TargetRow) => r.reachable === null ? ['t-mute', 'not scanned'] : r.reachable ? ['t-good', 'reachable'] : ['t-bad', 'unreachable'];
  const torBlocks = (r: TargetRow) => !!app.tor?.enabled && (r.exposure === 'internal' || /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)|\.local$|\.internal$/.test(r.host.split(':')[0]));
  const copy = (s: string) => navigator.clipboard?.writeText(s).then(() => app.say('copied')).catch(() => {});
</script>

<div class="top">
  <h1>Targets</h1>
  <span class="meta">the only sites VulnPilot will ever contact</span>
  {#if scope && !scope.error}<span class="tag mono">{scope.path}</span>{/if}
  <div class="right"><button class="btn primary" onclick={() => (app.addOpen = true)}>Add site</button></div>
</div>

{#if error}<div class="empty err">✖ {error}</div>{/if}

{#if scope?.error}
  <div class="sect">
    <div class="err">✖ {scope.error}</div>
    {#if scope.searched.length}<div class="t-mute" style="font-size:12px">Looked in: {scope.searched.join(' · ')}</div>{/if}
    <div class="chips" style="margin-top:6px">
      <span class="field" style="flex:1 1 320px"><input type="text" placeholder="/path/to/scope.yaml" bind:value={pathInput} aria-label="Path to scope.yaml" /></span>
      <button class="btn" onclick={savePath} disabled={!pathInput.trim()}>Use this file</button>
      <span class="t-mute">or</span>
      <button class="btn primary" onclick={() => (app.addOpen = true)}>Add a site (creates one)</button>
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

  <div class="split">
    <section class="pane grow scroll" aria-label="Websites">
      <table class="tbl">
        <thead><tr><th>Website</th><th>Ownership</th><th>Exposure</th><th>Data</th><th>Active</th><th>Reach</th><th>Open</th><th>Last scan</th></tr></thead>
        <tbody>
          {#each rows as r (r.host)}
            <tr class="click" class:sel={selected === r.host} onclick={() => (selected = r.host)}>
              <td class="mono">{r.scheme}://{r.host}</td>
              <td><span class="tag {own(r)[0]}">{own(r)[1]}</span></td>
              <td class="t-dim">{r.exposure}</td>
              <td class="t-dim">{r.data_sensitivity}</td>
              <td class="t-dim">{r.active_ok ? 'allowed' : '–'}</td>
              <td class={torBlocks(r) ? 't-warn' : reach(r)[0]}>{torBlocks(r) ? 'not over Tor' : reach(r)[1]}</td>
              <td class="mono">{#if r.open_critical}<span class="t-bad">{r.open_critical}c </span>{/if}{#if r.open_high}<span class="t-acc">{r.open_high}h </span>{/if}<span class="t-dim">{r.open_total || '–'}</span></td>
              <td class="t-dim nw">{when(r.last_scan_at)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !rows.length}<div class="empty">No websites in scope yet. Press <kbd>n</kbd> to add one.</div>{/if}
    </section>

    <aside class="pane inspector" aria-label="Selected website">
      {#if sel}
        <div class="sect"><h2 class="mono" style="margin:0;font-size:15px">{sel.host}</h2>
          {#if sel.ownership === 'no token yet' && scope.require_ownership_proof}<div class="t-warn" style="font-size:12px">Scans and recon skip this site until ownership is proven.</div>{/if}</div>
        {#if info}
          <div class="sect">
            <span class="lbl">Ownership proof · DNS TXT record</span>
            <span class="t-mute" style="font-size:12px">Name</span>
            <pre class="code">{info.record_name}</pre>
            <span class="t-mute" style="font-size:12px">or, at the parent domain</span>
            <pre class="code">{info.alt_record_name}</pre>
            <span class="t-mute" style="font-size:12px">Value</span>
            <pre class="code t-acc">{info.txt_value}</pre>
            <div class="chips"><button class="btn" onclick={() => copy(info!.txt_value)}>Copy value</button><button class="btn primary" onclick={check} disabled={checking}>Check DNS now</button></div>
            {#if verdict}<div class={verdict.startsWith('verified') ? 't-good' : 't-warn'} style="font-size:12px">{verdict}</div>{/if}
          </div>
        {/if}
        <div class="sect">
          <dl class="kv">
            <dt>Scheme</dt><dd>{sel.scheme}</dd>
            <dt>Exposure</dt><dd>{sel.exposure}</dd>
            <dt>Data</dt><dd>{sel.data_sensitivity} sensitivity</dd>
            <dt>Active checks</dt><dd>{sel.active_ok ? 'allowed when turned on for a scan' : 'never (passive only)'}</dd>
            <dt>Open findings</dt><dd>{sel.open_total}</dd>
            <dt>Last scan</dt><dd>{when(sel.last_scan_at)}</dd>
          </dl>
          <div class="t-mute" style="font-size:12px">Change these in the scope file; it is read again on every scan.</div>
        </div>
        <div class="actions">
          <button class="btn" onclick={() => app.openSite(sel!.host, 'findings')}>Findings</button>
          <button class="btn" onclick={() => app.openSite(sel!.host, 'recon')}>Recon</button>
          <button class="btn primary" onclick={() => app.start({ hosts: [sel!.host], active: false, nuclei: true })} disabled={app.running}>Scan</button>
        </div>
      {:else}<div class="empty">Select a website.</div>{/if}
    </aside>
  </div>
{/if}
