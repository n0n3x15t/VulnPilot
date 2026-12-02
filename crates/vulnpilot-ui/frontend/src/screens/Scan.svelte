<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import type { TargetRow } from '../lib/types';
  import Cmd from '../components/Cmd.svelte';
  import Pane from '../components/Pane.svelte';
  import Empty from '../components/Empty.svelte';

  let targets = $state<TargetRow[]>([]);
  let picked = $state<Record<string, boolean>>({});
  let wantActive = $state(false);
  let wantNuclei = $state(true);
  let error = $state<string | null>(null);

  $effect(() => {
    app.version;
    api.targets().then((t) => {
      targets = t;
      // new hosts (e.g. just added) start selected; choices already made are kept
      picked = Object.fromEntries(t.map((x) => [x.host, picked[x.host] ?? true]));
      error = null;
    }).catch((e) => (error = String(e)));
  });

  const chosen = $derived(targets.filter((t) => picked[t.host]));
  // --active only means something for hosts that opted in with active_ok. With none of those picked, the switch is off.
  const activeHosts = $derived(chosen.filter((t) => t.active_ok));
  const activeAvailable = $derived(activeHosts.length > 0);
  const active = $derived(wantActive && activeAvailable);

  function toggleAll(v: boolean) { picked = Object.fromEntries(targets.map((t) => [t.host, v])); }
  function go() {
    app.start({ hosts: chosen.map((t) => t.host), active, nuclei: wantNuclei });
  }
  const done = $derived(app.hosts.filter((h) => h.state === 'done' || h.state === 'skipped').length);
</script>

<Cmd text="vulnpilot-cli scan --host …" />

{#if error}<Empty text={error} error />{/if}

<div class="split">
  <Pane title="CHOOSE HOSTS · {chosen.length}/{targets.length}">
    <div class="chips" style="margin-bottom:8px">
      <button class="chip" onclick={() => toggleAll(true)}>all</button>
      <button class="chip" onclick={() => toggleAll(false)}>none</button>
    </div>
    {#each targets as t (t.host)}
      <label class="hostrow" style="grid-template-columns:24px minmax(0,1fr) auto;cursor:pointer">
        <input type="checkbox" bind:checked={picked[t.host]} disabled={app.running} />
        <span>{t.host}</span>
        <span class="hint">{t.active_ok ? 'active ok' : 'passive only'}</span>
      </label>
    {/each}
    {#if !targets.length}<Empty text="no hosts in scope. Add some on the targets screen." />{/if}

    <div style="margin-top:14px;display:flex;flex-direction:column;gap:10px">
      <label style="display:flex;gap:10px;align-items:flex-start;opacity:{activeAvailable ? 1 : 0.5}">
        <input type="checkbox" bind:checked={wantActive} disabled={!activeAvailable || app.running} />
        <span>
          <span class="k">--active</span> active checks
          <span class="hint" style="display:block">
            {#if activeAvailable}Runs only on hosts marked <span class="g">active ok</span>: {activeHosts.length} of {chosen.length} selected. It sends one benign malformed form POST at most, never to a login or admin path, and never tries a password.{:else}Disabled: none of the selected hosts has <span class="k">active_ok: true</span> in scope.yaml.{/if}
          </span>
        </span>
      </label>
      <label style="display:flex;gap:10px;align-items:flex-start">
        <input type="checkbox" bind:checked={wantNuclei} disabled={app.running} />
        <span>nuclei templates <span class="hint" style="display:block">Routed through the scope proxy, so every request is still scope-checked. Skipped cleanly if nuclei is not installed.</span></span>
      </label>
      <div class="chips">
        <button class="btn" onclick={go} disabled={app.running || !chosen.length}>▶ start scan</button>
        <button class="btn danger" onclick={() => app.stop()} disabled={!app.running}>■ stop</button>
        <span class="hint">shortcut <span class="g">s</span></span>
      </div>
    </div>
  </Pane>

  <Pane title={app.running ? `RUNNING · ${done}/${app.hosts.length}` : 'PROGRESS'}>
    {#if !app.hosts.length}
      <Empty text="nothing running. Choose hosts and start a scan." />
    {:else}
      {#each app.hosts as h (h.host)}
        <div class="hostrow">
          <span class:g={h.state === 'running'} class:dim={h.state === 'waiting'}>{h.host}</span>
          <span class={h.state === 'done' ? 'g' : h.state === 'skipped' ? 'a' : 'b'} style="display:block">
            <span class="bar" style="width:{h.state === 'done' ? 100 : h.state === 'running' ? Math.min(92, 8 + h.checks * 7) : 0}%;height:10px;animation:none;transition:width .4s steps(12)"></span>
          </span>
          <span class="num hint">{h.state === 'done' ? (h.reachable ? `${h.findings} found` : 'down') : h.state}</span>
        </div>
      {/each}
    {/if}
    {#if app.log.length}
      <div class="log" style="margin-top:10px" aria-live="polite">
        {#each app.log as l (l.id)}<div class="ln {l.cls}" style="white-space:pre-wrap;overflow-wrap:anywhere">{l.text}</div>{/each}
      </div>
    {/if}
    {#if app.result}
      <div style="margin-top:12px;border-top:1px solid var(--line);padding-top:10px">
        {#if 'error' in app.result}
          <div class="err" style="overflow-wrap:anywhere">✖ {app.result.error}</div>
        {:else}
          {@const r = app.result.ok}
          <div class={r.stopped ? 'a' : 'g'}>{r.stopped ? '■ stopped' : r.incomplete ? '◐ finished, but not everything was checked' : '✓ finished'}</div>
          <div class="kv"><span class="dim">new / resolved / escalated</span><span><span class="r">+{r.new}</span> <span class="g">−{r.resolved}</span> <span class="a">↑{r.escalated}</span></span></div>
          <div class="kv"><span class="dim">crit / high / med / low</span><span>{r.counts.critical} / {r.counts.high} / {r.counts.medium} / {r.counts.low}</span></div>
          {#if r.kev}<div class="r alarm">✖ {r.kev} KEV match(es)</div>{/if}
          {#each r.notes as n}<div class="hint" style="overflow-wrap:anywhere">· {n}</div>{/each}
          <div class="chips" style="margin-top:8px">
            <button class="btn" onclick={() => app.go('findings')}>view findings</button>
            {#if r.scan_id !== null}<button class="btn" onclick={() => api.openReport(r.scan_id!).catch((e) => app.say(String(e)))}>open HTML report</button>{/if}
          </div>
        {/if}
      </div>
    {/if}
  </Pane>
</div>
