<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { when } from '../lib/format';
  import type { OwnershipInfo, ScopeState, TargetRow } from '../lib/types';
  import Cmd from '../components/Cmd.svelte';
  import Pane from '../components/Pane.svelte';
  import Empty from '../components/Empty.svelte';

  let rows = $state<TargetRow[]>([]);
  let scope = $state<ScopeState | null>(null);
  let error = $state<string | null>(null);
  let pathInput = $state('');
  let info = $state<OwnershipInfo | null>(null);
  let verdict = $state<string | null>(null);

  async function load() {
    try {
      scope = await api.scopeState();
      error = null;
      rows = scope.error ? [] : await api.targets();
    } catch (e) { error = String(e); }
  }
  $effect(() => { app.version; load(); });

  async function savePath() {
    try { scope = await api.setScopePath(pathInput); await load(); } catch (e) { app.say(String(e)); }
  }
  async function showRecord(host: string) {
    verdict = null;
    try { info = await api.ownershipInfo(host); } catch (e) { app.say(String(e)); }
  }
  async function check(host: string) {
    verdict = 'checking DNS…';
    try { verdict = await api.checkOwnership(host); } catch (e) { verdict = String(e); }
  }
</script>

<Cmd text="vulnpilot-cli scope list" />

{#if error}<Empty text={error} error />{/if}

{#if scope?.error}
  <Pane title="SCOPE FILE">
    <div class="err" style="overflow-wrap:anywhere">✖ {scope.error}</div>
    {#if scope.searched.length}<div class="hint" style="margin:8px 0">looked in: {scope.searched.join(' · ')}</div>{/if}
    <div class="chips" style="margin-top:10px">
      <input type="text" style="flex:1 1 300px" placeholder="/path/to/scope.yaml" bind:value={pathInput} aria-label="Path to scope.yaml" />
      <button class="btn" onclick={savePath} disabled={!pathInput.trim()}>use this file</button>
    </div>
  </Pane>
{:else if scope}
  <div class="hint" style="margin-bottom:-8px">The <b>scope</b> is your allowlist: the only sites VulnPilot will ever send a request to. Anything not listed here is refused, even if a page redirects to it.</div>
  <div class="hint">scope file: <span class="g">{scope.path}</span> · {scope.host_count} host(s) · {scope.rate_limit_per_sec} req/s · {scope.max_concurrency} per host · ownership proof {scope.require_ownership_proof ? 'required' : 'off'}</div>
  <Pane title="IN-SCOPE HOSTS · {rows.length}">
    <table class="t">
      <thead><tr><th>HOST</th><th>EXPOSURE</th><th>DATA</th><th>ACTIVE</th><th>OPEN</th><th>LAST SCAN</th><th>OWNERSHIP</th></tr></thead>
      <tbody>
        {#each rows as r, i (r.host)}
          <tr class="ln" style="animation-delay:{i * 60}ms">
            <td>
              <span class={r.reachable === false ? 'r' : r.reachable ? 'g' : 'dim'}>●</span>
              {r.scheme}://{r.host}
            </td>
            <td>{r.exposure}</td>
            <td>{r.data_sensitivity}</td>
            <td>{r.active_ok ? 'allowed' : '–'}</td>
            <td>
              {#if r.open_critical}<span class="r">{r.open_critical}c</span>{/if}
              {#if r.open_high}<span class="a">{r.open_high}h</span>{/if}
              <span class="dim">{r.open_total} total</span>
            </td>
            <td class="dim">{when(r.last_scan_at)}</td>
            <td>
              <span class={r.ownership === 'no token yet' ? 'a' : 'dim'}>{r.ownership}</span>
              {#if r.ownership !== 'not required'}<button class="link" onclick={() => showRecord(r.host)}>record</button>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </Pane>
  {#if info}
    <Pane title="DNS TXT RECORD · {info.hostname}">
      <div class="hint">Publish this TXT record to prove you own the host. VulnPilot refuses to scan hosts without it (when proof is required).</div>
      <div class="kv"><span class="dim">name</span><span class="g">{info.record_name}</span></div>
      <div class="kv"><span class="dim">or</span><span>{info.alt_record_name}</span></div>
      <div class="kv"><span class="dim">value</span><span class="g">{info.txt_value}</span></div>
      <div class="chips" style="margin-top:10px">
        <button class="btn" onclick={() => info && check(info.hostname)}>check DNS now</button>
        {#if verdict}<span class={verdict.startsWith('verified') ? 'ok' : 'a'}>{verdict}</span>{/if}
      </div>
    </Pane>
  {/if}
{/if}
