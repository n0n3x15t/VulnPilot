<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import type { LocalToolInfo, TargetRow, ToolInfo, ToolOutcome } from '../lib/types';
  import Sev from '../components/Sev.svelte';

  let targets = $state<TargetRow[]>([]);
  let tools = $state<ToolInfo[]>([]);
  let picked = $state<Record<string, boolean>>({});
  let active = $state(false);
  let busy = $state<string | null>(null); // the tool id currently running
  let results = $state<Record<string, ToolOutcome | { error: string }>>({});
  let error = $state<string | null>(null);

  // tools that read a folder of your own code instead of a host
  let local = $state<LocalToolInfo[]>([]);
  let folder = $state('');
  let lbusy = $state<string | null>(null);
  let lres = $state<Record<string, ToolOutcome | { error: string }>>({});
  $effect(() => { api.toolsLocalList().then((t) => (local = t)).catch((e) => (error = String(e))); });
  async function runLocal(t: LocalToolInfo) {
    lbusy = t.id;
    try { lres = { ...lres, [t.id]: await api.toolsRunLocal(t.id, folder) }; }
    catch (e) { lres = { ...lres, [t.id]: { error: e instanceof Error ? e.message : String(e) } }; }
    finally { lbusy = null; }
  }

  $effect(() => { app.version; api.targets().then((t) => (targets = t)).catch((e) => (error = String(e))); });
  $effect(() => { api.toolsList().then((t) => (tools = t)).catch((e) => (error = String(e))); });

  const host = $derived(app.reconSite && targets.some((t) => t.host === app.reconSite) ? app.reconSite : targets[0]?.host ?? null);
  const target = $derived(targets.find((t) => t.host === host) ?? null);
  const runnable = (t: ToolInfo) => t.installed && !t.via_scan && (t.intensity === 'passive' || (active && (target?.active_ok ?? false)));
  const anyPicked = $derived(tools.some((t) => picked[t.id] && runnable(t)));
  const installed = $derived(tools.filter((t) => t.installed).length);

  async function runOne(t: ToolInfo) {
    if (!host) return;
    busy = t.id;
    try {
      results = { ...results, [t.id]: await api.toolsRun(host, t.id, active) };
    } catch (e) {
      results = { ...results, [t.id]: { error: e instanceof Error ? e.message : String(e) } };
    } finally {
      busy = null;
    }
  }
  async function runSelected() {
    if (!host) return;
    for (const t of tools) if (picked[t.id] && runnable(t)) await runOne(t);
  }
  function why(t: ToolInfo): string {
    if (t.via_scan) return 'runs inside the scan';
    if (!t.installed) return 'not installed';
    if (t.intensity === 'active' && !active) return 'needs active mode';
    if (t.intensity === 'active' && !(target?.active_ok ?? false)) return 'host not opted in';
    return 'ready';
  }
  const hasResult = (id: string): ToolOutcome | null => { const r = results[id]; return r && !('error' in r) ? r : null; };
  const resultErr = (id: string): string | null => { const r = results[id]; return r && 'error' in r ? r.error : null; };
</script>

{#snippet outcome(r: ToolOutcome)}
              <div class="t-mute" style="overflow-wrap:anywhere">$ {r.command}</div>
              <div class="t-dim">{r.timed_out ? 'timed out' : r.exit_ok ? 'ok' : 'exited non-zero'} · {(r.duration_ms / 1000).toFixed(1)}s{r.note ? ` · ${r.note}` : ''}</div>
              {#each r.artifacts ?? [] as a (a)}<div><button class="btn sm" onclick={() => api.openArtifact(a).catch((e) => app.say(String(e)))}>open screenshot</button> <span class="t-mute mono" style="font-size:11px;overflow-wrap:anywhere">{a}</span></div>{/each}
              {#each r.findings as f, i (i)}
                <div style="display:flex;gap:9px;align-items:baseline;padding:3px 0"><Sev sev={f.severity} /><span style="flex:1;min-width:0"><b>{f.title}</b> <span class="t-mute">{f.host}{f.endpoint.startsWith('/') ? '' : ' · '}{f.endpoint}</span><div class="t-dim" style="overflow-wrap:anywhere">{f.evidence.note}</div></span></div>
              {/each}
              {#if r.facts.length}
                <details style="margin-top:4px"><summary class="t-mute" style="cursor:pointer">{r.facts.length} fact(s)</summary>
                  <div class="t-dim" style="font-size:11px;line-height:1.6;max-height:200px;overflow:auto">{#each r.facts as fact, i (i)}<div style="overflow-wrap:anywhere">{fact}</div>{/each}</div>
                </details>
              {/if}
              {#if !r.findings.length && !r.facts.length}<div class="t-mute">no findings or facts</div>{/if}
{/snippet}

<div class="fill">
  <div class="top">
    <h1>tools<span class="dim">· {installed}/{tools.length} installed</span></h1>
    <select class="field" style="max-width:260px" value={host ?? ''} onchange={(e) => (app.reconSite = (e.currentTarget as HTMLSelectElement).value)} aria-label="Target website">
      {#each targets as t (t.host)}<option value={t.host}>{t.host} · {t.active_ok ? 'active ok' : 'passive only'}</option>{/each}
    </select>
    <div class="right">
      <label class="chip" class:on={active} title="Active tools send port scans or injection probes. The host must also have active_ok set."><input type="checkbox" bind:checked={active} style="margin:0" /> active mode</label>
      <button class="btn primary" onclick={runSelected} disabled={!!busy || !host || !anyPicked}>{busy ? `running ${busy}…` : '▶ run selected'}</button>
    </div>
  </div>
  <div class="t-mute" style="padding:7px 18px;border-bottom:1px solid var(--line);font-size:11.5px">
    Runs only after ownership is proven, only against in-scope hosts, rate-limited and audit-logged. Active tools also need <b>active mode</b> and <span class="t-acc">active_ok</span> on the host.
    {#if app.tor?.enabled}<span class="t-warn"> Tor is on: external tools are disabled until you turn it off.</span>{/if}
    {#if target && !target.active_ok}<span> This site is passive-only.</span>{/if}
  </div>
  {#if error}<div class="empty err">✖ {error}</div>{/if}

  <div class="scroll tblzone">
    <table class="tbl fixed">
      <colgroup><col style="width:38px" /><col style="width:130px" /><col style="width:84px" /><col /><col style="width:170px" /><col style="width:70px" /></colgroup>
      <thead><tr><th></th><th>tool</th><th>intensity</th><th>what it does</th><th>gate</th><th></th></tr></thead>
      <tbody>
        {#each tools as t (t.id)}
          {@const r = hasResult(t.id)}
          {@const err = resultErr(t.id)}
          <tr data-tool={t.id}>
            <td><input type="checkbox" bind:checked={picked[t.id]} disabled={!runnable(t)} style="margin:0" aria-label={`select ${t.id}`} /></td>
            <td class="k" class:t-mute={!runnable(t)}>{t.id}</td>
            <td class={t.intensity === 'active' ? 't-warn' : 't-dim'}>{t.intensity}</td>
            <td class="ell t-dim" title={t.summary}>{t.summary}</td>
            <td class={why(t) === 'ready' ? 't-good' : 't-mute'}>{why(t)}</td>
            <td><button class="btn sm" onclick={() => runOne(t)} disabled={!runnable(t) || !!busy || !host}>{busy === t.id ? '…' : 'run'}</button></td>
          </tr>
          {#if err}<tr><td></td><td colspan="5" class="t-bad">✖ {err}</td></tr>{/if}
          {#if r}
            <tr><td></td><td colspan="5" style="white-space:normal;background:var(--bg2)">
              {@render outcome(r)}
            </td></tr>
          {/if}
        {/each}
      </tbody>
    </table>

    <div class="ph" style="margin-top:14px"><h2>Your code</h2><span class="hint">reads a project folder on this computer: no host, nothing is sent to a target</span></div>
    <div class="fbar">
      <label class="field" style="flex:1 1 320px"><input type="text" placeholder="/path/to/project" bind:value={folder} aria-label="Project folder" /></label>
      {#each local as t (t.id)}
        <button class="btn" onclick={() => runLocal(t)} disabled={!t.installed || !folder.trim() || !!lbusy || (t.network && !!app.tor?.enabled)} title={t.installed ? t.summary : `${t.id} is not installed`}>{lbusy === t.id ? '…' : '▶'} {t.id}{t.installed ? '' : ' (not installed)'}</button>
      {/each}
    </div>
    <div class="t-mute" style="padding:6px 18px;font-size:11.5px">gitleaks is fully offline; secret values are redacted. trivy and grype download a vulnerability database, so they are off while Tor is on.</div>
    {#each local as t (t.id)}
      {@const r = lres[t.id]}
      {#if r}
        <div style="padding:8px 18px;border-top:1px solid var(--line2)">
          <b>{t.id}</b>
          {#if 'error' in r}<div class="t-bad">✖ {r.error}</div>{:else}{@render outcome(r)}{/if}
        </div>
      {/if}
    {/each}
  </div>
</div>
