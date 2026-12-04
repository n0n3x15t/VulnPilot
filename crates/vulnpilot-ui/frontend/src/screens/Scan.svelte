<script lang="ts">
  import { api } from '../lib/api';
  import { PIPELINE, app } from '../lib/app.svelte';
  import type { TargetRow } from '../lib/types';

  let targets = $state<TargetRow[]>([]);
  let picked = $state<Record<string, boolean>>({});
  let wantActive = $state(false);
  let wantNuclei = $state(true);
  let follow = $state(true);
  let now = $state(Date.now());
  let logBox: HTMLDivElement | undefined = $state();

  $effect(() => {
    app.version;
    api.targets().then((t) => {
      targets = t;
      picked = Object.fromEntries(t.map((x) => [x.host, picked[x.host] ?? true]));
    }).catch(() => {});
  });
  $effect(() => {
    if (!app.running) return;
    const id = setInterval(() => (now = Date.now()), 1000);
    return () => clearInterval(id);
  });
  $effect(() => { app.requests.length; if (follow && logBox) logBox.scrollTop = logBox.scrollHeight; });

  const chosen = $derived(targets.filter((t) => picked[t.host]));
  const activeHosts = $derived(chosen.filter((t) => t.active_ok));
  const active = $derived(wantActive && activeHosts.length > 0);
  const elapsed = $derived(app.startedAt ? Math.max(0, Math.round(((app.endedAt ?? now) - app.startedAt) / 1000)) : 0);
  const mmss = (s: number) => `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
  const rate = $derived(elapsed ? (app.counters.requests / elapsed).toFixed(1) : '0.0');
  const done = $derived(app.scanHosts.filter((h) => h.state === 'done' || h.state === 'skipped').length);
  const shortCheck = (c: string) => c.replace('software-fingerprint', 'tech').replace('security-headers', 'headers').replace('exposed-files', 'files').replace('cookie-flags', 'cookies').replace('wp-user-enum', 'wp').replace('email-dns', 'email').replace('origin-exposure', 'origin').replace('info-disclosure', 'info').replace('surface-map', 'surface').replace('api-auth-missing', 'api-auth').replace('verbose-errors', 'errors').replace('auth-rate-limit', 'rate').replace('default-cred-advisory', 'creds');
  const outcomeCls = (o: string) => o.startsWith('BLOCKED') ? 't-bad' : o.startsWith('ERROR') ? 't-warn' : o.startsWith('2') ? 't-good' : o.startsWith('3') ? 't-info' : 't-warn';
  function start() { app.start({ hosts: chosen.map((t) => t.host), active, nuclei: wantNuclei }); }
  const live = $derived(app.running || app.scanHosts.length > 0);
</script>

<div class="top">
  <h1>scan{#if app.running}<span class="dim">· running · host {done}/{app.scanHosts.length}</span>
    {:else if app.result && 'ok' in app.result}<span class={app.result.ok.stopped ? 't-warn' : 't-good'}>· {app.result.ok.stopped ? 'stopped' : app.result.ok.incomplete ? 'finished, not everything checked' : 'finished'}</span>{/if}</h1>
  <span class="meta">read-only · scope-checked, rate-limited, audit-logged{app.tor?.enabled ? ' · via Tor' : ''}</span>
  <div class="right">
    {#if app.running}<button class="btn danger" onclick={() => app.stop()}>■ stop</button>
    {:else}<button class="btn primary" onclick={start} disabled={!chosen.length}>▶ start scan</button>{/if}
  </div>
</div>

<div class="sect" style="gap:10px" aria-label="Scan setup">
  <div class="chips" role="group" aria-label="Websites to scan">
    <span class="lbl" style="margin-right:4px">Websites</span>
    {#each targets as t (t.host)}
      <label class="chip" class:on={picked[t.host]}><input type="checkbox" bind:checked={picked[t.host]} disabled={app.running} style="margin:0" /><span class="mono">{t.host}</span>{#if t.active_ok}<span class="t-mute" style="font-size:12.5px">active ok</span>{/if}</label>
    {/each}
    <button class="chip" onclick={() => (picked = Object.fromEntries(targets.map((t) => [t.host, true])))} disabled={app.running}>all</button>
    <button class="chip" onclick={() => (picked = Object.fromEntries(targets.map((t) => [t.host, false])))} disabled={app.running}>none</button>
    {#if !targets.length}<span class="t-mute">No websites yet: press <kbd>n</kbd> to add one.</span>{/if}
  </div>
  <div class="chips">
    <span class="lbl" style="margin-right:4px">Options</span>
    <label class="chip" class:on={active} title={activeHosts.length ? 'Only on sites marked active ok. At most one harmless form submission; never logs in.' : 'None of the selected sites allows active checks'}>
      <input type="checkbox" bind:checked={wantActive} disabled={!activeHosts.length || app.running} style="margin:0" />Active checks {activeHosts.length ? `(${activeHosts.length} of ${chosen.length} sites)` : '(no selected site allows them)'}
    </label>
    <label class="chip" class:on={wantNuclei}><input type="checkbox" bind:checked={wantNuclei} disabled={app.running} style="margin:0" />Nuclei templates (safe, via scope proxy)</label>
  </div>
</div>

{#if live}
  <div class="page" style="flex:none;padding-bottom:0">
    <div class="pipe" aria-label="Scan pipeline">
      {#each PIPELINE as s, i (s)}
        {#if i}<span class="arr">→</span>{/if}
        <span class="stage {app.running ? (i < app.stageIdx ? 'done' : i === app.stageIdx ? 'live' : '') : app.result ? (i < 4 || ('ok' in app.result && app.result.ok.scan_id !== null) ? 'done' : '') : ''}"><span class="d"></span>{s}</span>
      {/each}
      <span style="margin-left:auto;color:var(--mute)">{app.running ? `elapsed ${mmss(elapsed)}` : app.result ? `took ${mmss(elapsed)}` : ''}</span>
    </div>
  </div>
  <div class="stats" style="margin-top:12px;border-top:1px solid var(--line)">
    <div class="stat"><div class="k">Elapsed</div><div class="v mono">{mmss(elapsed)}</div></div>
    <div class="stat"><div class="k">Requests</div><div class="v mono">{app.counters.requests}</div></div>
    <div class="stat"><div class="k">Rate</div><div class="v mono">{rate}/s</div></div>
    <div class="stat"><div class="k">Blocked</div><div class="v mono {app.counters.blocked ? 't-bad' : 't-good'}">{app.counters.blocked}</div><div class="s">off-scope attempts refused</div></div>
    <div class="stat"><div class="k">Errors</div><div class="v mono {app.counters.errors ? 't-warn' : ''}">{app.counters.errors}</div></div>
    <div class="stat"><div class="k">Findings</div><div class="v mono t-acc">{app.counters.findings}</div></div>
  </div>

  <section aria-labelledby="mx" style="border-bottom:1px solid var(--line)">
    <div class="ph"><h2 id="mx">Checks by website</h2>
      <span class="hint"><span class="t-good">✓</span> clean · <span class="t-bad">n</span> findings · <span class="t-acc">●</span> running · <span class="t-mute">·</span> waiting · <span class="t-mute">—</span> skipped</span></div>
    <div class="scroll">
      <table class="tbl" style="font-size:13.5px">
        <thead><tr><th>Website</th>{#each app.checks as c (c)}<th style="text-align:center;font-size:12.5px" title={c}>{shortCheck(c)}</th>{/each}<th class="num">State</th></tr></thead>
        <tbody>
          {#each app.scanHosts as h (h.host)}
            <tr>
              <td class="mono nw {h.state === 'running' ? 't-acc' : h.state === 'skipped' ? 't-mute' : ''}">{h.host}</td>
              {#each app.checks as c (c)}
                {@const cell = app.matrix[h.host]?.[c]}
                <td class="mono" style="text-align:center;font-weight:600" title="{h.host} · {c}">
                  {#if h.state === 'skipped'}<span class="t-mute">—</span>
                  {:else if !cell}<span class="t-mute">·</span>
                  {:else if cell.state === 'running'}<span class="t-acc">●</span>
                  {:else if cell.findings}<span class="t-bad">{cell.findings}</span>
                  {:else}<span class="t-good">✓</span>{/if}
                </td>
              {/each}
              <td class="num nw {h.state === 'skipped' ? 't-warn' : 't-dim'}" title={h.reason ?? ''}>{h.state === 'done' ? (h.reachable ? `${h.findings} found` : 'unreachable') : h.state}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>

  <div class="split" style="min-height:300px">
    <section class="pane grow" aria-labelledby="rl">
      <div class="ph"><h2 id="rl">Request log</h2><span class="hint">the same lines as the audit log</span>
        <label class="chip" class:on={follow} style="margin-left:auto"><input type="checkbox" bind:checked={follow} style="margin:0" />follow</label></div>
      <div bind:this={logBox} role="log" aria-label="Request log" class="mono" style="flex:1;min-height:220px;max-height:60vh;overflow:auto;padding:8px 16px;background:var(--code);font-size:13.5px;line-height:1.8">
        {#each app.requests as l (l.id)}
          <div style="display:flex;gap:12px;white-space:nowrap"><span class="t-mute">{l.t}</span><span style="width:56px" class={l.method === 'GET' ? 't-info' : 't-acc'}>{l.method}</span><span style="width:120px;overflow:hidden;text-overflow:ellipsis" class={outcomeCls(l.outcome)}>{l.outcome}</span><span style="color:var(--fg2);overflow:hidden;text-overflow:ellipsis">{l.host}{l.path}</span><span class="t-mute" style="margin-left:auto">{l.check}</span></div>
        {/each}
        {#if !app.requests.length}<div class="t-mute">waiting for the first request…</div>{/if}
      </div>
    </section>
    <aside class="pane inspector" aria-labelledby="ev">
      <div class="ph"><h2 id="ev">Activity</h2></div>
      <div style="flex:1;overflow:auto">
        {#each app.notes as n (n.id)}<div style="padding:7px 16px;border-bottom:1px solid var(--line2);font-size:13.5px"><span class="t-mute mono">{n.t}</span> <span class={n.tone ? `t-${n.tone}` : ''}>{n.text}</span></div>{/each}
      </div>
      {#if app.result}
        <div class="sect" style="border-top:1px solid var(--line)">
          {#if 'error' in app.result}<div class="err">✖ {app.result.error}</div>
          {:else}
            {@const r = app.result.ok}
            <dl class="kv"><dt>New / fixed</dt><dd><span class="t-bad">+{r.new}</span> <span class="t-good">−{r.resolved}</span> {#if r.escalated}<span class="t-acc">↑{r.escalated} worse</span>{/if}</dd>
              <dt>By severity</dt><dd>{r.counts.critical} critical · {r.counts.high} high · {r.counts.medium} medium · {r.counts.low} low</dd>
              {#if r.kev}<dt>Exploited</dt><dd class="t-bad">{r.kev} KEV match(es)</dd>{/if}</dl>
            {#each r.notes as n}<div class="t-mute" style="font-size:13.5px">· {n}</div>{/each}
            <div class="chips"><button class="btn primary" onclick={() => { app.site = 'all'; app.go('findings'); }}>View findings</button>
              {#if r.scan_id !== null}<button class="btn" onclick={() => api.openReport(r.scan_id!).catch((e) => app.say(String(e)))}>Open HTML report</button>{/if}</div>
          {/if}
        </div>
      {/if}
    </aside>
  </div>
{:else}
  <div class="empty" style="padding:32px 16px">Pick the websites and options above, then <b>Start scan</b>. You will see every check and every request here as it happens.</div>
{/if}
