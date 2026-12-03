<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { buildSites } from '../lib/sites';
  import type { TargetRow, ToolInfo, ToolOutcome } from '../lib/types';
  import SiteList from '../components/SiteList.svelte';
  import Sev from '../components/Sev.svelte';

  let targets = $state<TargetRow[]>([]);
  let tools = $state<ToolInfo[]>([]);
  let picked = $state<Record<string, boolean>>({});
  let active = $state(false);
  let busy = $state<string | null>(null); // the tool id currently running
  let results = $state<Record<string, ToolOutcome | { error: string }>>({});
  let error = $state<string | null>(null);

  $effect(() => { app.version; api.targets().then((t) => (targets = t)).catch((e) => (error = String(e))); });
  $effect(() => { api.toolsList().then((t) => (tools = t)).catch((e) => (error = String(e))); });

  const sites = $derived(buildSites(targets, []));
  const host = $derived(app.reconSite && targets.some((t) => t.host === app.reconSite) ? app.reconSite : targets[0]?.host ?? null);
  const target = $derived(targets.find((t) => t.host === host) ?? null);
  const runnable = (t: ToolInfo) => t.installed && !t.via_scan && (t.intensity === 'passive' || (active && (target?.active_ok ?? false)));
  const anyPicked = $derived(tools.some((t) => picked[t.id] && runnable(t)));

  async function runOne(t: ToolInfo) {
    if (!host) return;
    busy = t.id;
    try {
      const out = await api.toolsRun(host, t.id, active);
      results = { ...results, [t.id]: out };
    } catch (e) {
      results = { ...results, [t.id]: { error: e instanceof Error ? e.message : String(e) } };
    } finally {
      busy = null;
    }
  }

  async function runSelected() {
    if (!host) return;
    for (const t of tools) {
      if (picked[t.id] && runnable(t)) await runOne(t);
    }
  }

  function why(t: ToolInfo): string {
    if (t.via_scan) return 'runs inside the scan';
    if (!t.installed) return 'not installed';
    if (t.intensity === 'active' && !active) return 'needs active mode';
    if (t.intensity === 'active' && !(target?.active_ok ?? false)) return 'host not opted in';
    return '';
  }
  const hasResult = (id: string): ToolOutcome | null => {
    const r = results[id];
    return r && !('error' in r) ? r : null;
  };
  const resultErr = (id: string): string | null => {
    const r = results[id];
    return r && 'error' in r ? r.error : null;
  };
</script>

<div class="split" style="flex:1">
  <aside class="pane rail" aria-label="Websites">
    <div class="ph" style="background:var(--panel);min-height:52px"><h2>Websites</h2><span class="hint">pick a target</span></div>
    <SiteList {sites} selected={host ?? ''} showAll={false} onpick={(id) => (app.reconSite = id)} sub={(s) => (s.target?.active_ok ? 'active tools allowed' : 'passive only')} />
  </aside>

  <div class="pane grow" style="flex:999 1 700px">
    <div class="top">
      <h1><span class="t-mute" style="font-weight:500">Tools ·</span> <span class="mono">{host ?? 'no website'}</span></h1>
      <div class="right">
        <label class="chip" class:on={active} title="Active tools send port scans or injection probes. The host must also have active_ok set.">
          <input type="checkbox" bind:checked={active} style="margin:0" /> Active mode
        </label>
        <button class="btn primary" onclick={runSelected} disabled={!!busy || !host || !anyPicked}>{busy ? `Running ${busy}…` : 'Run selected'}</button>
      </div>
    </div>
    <div class="t-mute" style="padding:8px 16px;border-bottom:1px solid var(--line);font-size:12px">
      External tools run only after ownership is proven, only against in-scope hosts, rate-limited and audit-logged.
      Active tools (port scans, injection probes) also need <b>Active mode</b> above and <span class="mono">active_ok</span> on the host.
      {#if app.tor?.enabled}<span class="t-warn"> · Tor is on: external tools are disabled until you turn it off.</span>{/if}
    </div>

    {#if error}<div class="empty err">✖ {error}</div>{/if}
    {#if target && !target.active_ok}<div class="t-dim" style="padding:6px 16px;font-size:12px;border-bottom:1px solid var(--line2)">This website is passive-only. Set <span class="mono">active_ok: true</span> in the scope file to allow active tools here.</div>{/if}

    <div style="flex:1;overflow:auto">
      {#each tools as t (t.id)}
        {@const r = hasResult(t.id)}
        {@const err = resultErr(t.id)}
        {@const reason = why(t)}
        <div style="border-bottom:1px solid var(--line2)" data-tool={t.id}>
          <div style="display:flex;gap:12px;align-items:center;padding:10px 16px">
            <input type="checkbox" bind:checked={picked[t.id]} disabled={!runnable(t)} style="margin:0" aria-label={`select ${t.id}`} />
            <span class="mono" style="min-width:120px;font-weight:600" class:t-mute={!runnable(t)}>{t.id}</span>
            <span class="tag {t.intensity === 'active' ? 'warn' : ''}" style="min-width:64px;text-align:center">{t.intensity}</span>
            <span style="flex:1;min-width:0" class="t-dim">{t.summary}</span>
            {#if reason}<span class="t-mute" style="font-size:12px;white-space:nowrap">{reason}</span>{/if}
            <button class="btn" onclick={() => runOne(t)} disabled={!runnable(t) || !!busy || !host}>{busy === t.id ? '…' : 'Run'}</button>
          </div>

          {#if err}<div class="t-bad" style="padding:0 16px 10px 48px;font-size:12px">✖ {err}</div>{/if}
          {#if r}
            <div style="padding:0 16px 12px 48px">
              <div class="mono t-mute" style="font-size:11px;overflow-wrap:anywhere">$ {r.command}</div>
              <div class="t-dim" style="font-size:12px">{r.timed_out ? 'timed out' : r.exit_ok ? 'ok' : 'exited non-zero'} · {(r.duration_ms / 1000).toFixed(1)}s{r.note ? ` · ${r.note}` : ''}</div>
              {#if r.findings.length}
                <div style="margin-top:6px">
                  {#each r.findings as f, i (i)}
                    <div style="display:flex;gap:8px;align-items:baseline;padding:3px 0">
                      <Sev sev={f.severity} />
                      <span style="flex:1;min-width:0"><b>{f.title}</b> <span class="t-mute mono" style="font-size:12px">{f.host}{f.endpoint}</span><div class="t-dim" style="font-size:12px;overflow-wrap:anywhere">{f.evidence.note}</div></span>
                    </div>
                  {/each}
                </div>
              {/if}
              {#if r.facts.length}
                <details style="margin-top:4px"><summary class="t-mute" style="font-size:12px;cursor:pointer">{r.facts.length} fact(s)</summary>
                  <div class="mono t-dim" style="font-size:11px;line-height:1.6;max-height:220px;overflow:auto">{#each r.facts as fact, i (i)}<div style="overflow-wrap:anywhere">{fact}</div>{/each}</div>
                </details>
              {/if}
              {#if !r.findings.length && !r.facts.length}<div class="t-mute" style="font-size:12px">no findings or facts</div>{/if}
            </div>
          {/if}
        </div>
      {/each}
    </div>
  </div>
</div>
