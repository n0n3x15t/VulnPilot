<script lang="ts">
  // Traffic: read-only capture of your own browsing of in-scope websites.
  import { untrack } from 'svelte';
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import type { Sev as SevT, TrafficEntry, TrafficEntrySummary, TrafficSaved, TrafficStatus } from '../lib/types';
  import Sev from '../components/Sev.svelte';

  let status = $state<TrafficStatus | null>(null);
  let rows = $state<TrafficEntrySummary[]>([]);
  let selected = $state<number | null>(null);
  let entry = $state<TrafficEntry | null>(null);
  let tab = $state<'overview' | 'request' | 'response' | 'issues'>('response');
  let showSetup = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let siteFilter = $state('all');
  let kind = $state<'all' | 'api' | 'documents' | 'errors' | 'issues'>('all');
  let q = $state('');
  let follow = $state(true);
  let portInput = $state('');
  let confirmRemove = $state(false);
  let listBox: HTMLElement | undefined = $state();

  async function refresh() {
    try { status = await api.trafficStatus(); portInput ||= String(status.settings.port); } catch (e) { error = String(e); }
  }
  async function pull() {
    const after = rows.length ? rows[rows.length - 1].id : 0;
    try {
      const more = await api.trafficList(after);
      if (more.length) rows = [...rows, ...more].slice(-5000);
    } catch { /* next tick */ }
  }
  // reload when stored data may have changed; untracked so reading `rows` inside does not re-trigger this effect
  $effect(() => { app.version; untrack(() => { refresh(); rows = []; pull(); }); });
  $effect(() => {
    if (!status?.running) return;
    const id = setInterval(() => { pull(); refresh(); }, 1000);
    return () => clearInterval(id);
  });
  $effect(() => { rows.length; if (follow && listBox && status?.running) listBox.scrollTop = listBox.scrollHeight; });
  $effect(() => {
    if (selected === null) { entry = null; return; }
    api.trafficEntry(selected).then((e) => (entry = e)).catch(() => (entry = null));
  });

  const needsSetup = $derived(!!status && (!status.ca.exists || (status.platform_can_trust && status.ca.trusted === false)));
  const setupView = $derived(showSetup || (needsSetup && !status?.running && rows.length === 0));
  const sites = $derived([...new Set(rows.map((r) => r.site))].sort());
  const shown = $derived(rows.filter((r) =>
    (siteFilter === 'all' || r.site === siteFilter) &&
    (kind === 'all' || (kind === 'api' && (r.kind === 'json' || r.kind === 'xml')) || (kind === 'documents' && r.kind === 'html') || (kind === 'errors' && r.status >= 400) || (kind === 'issues' && r.issues > 0)) &&
    (!q.trim() || `${r.method} ${r.status} ${r.site}${r.path}`.toLowerCase().includes(q.trim().toLowerCase()))));
  const issueRows = $derived(rows.filter((r) => r.issues > 0).slice(-30).reverse());
  const errors = $derived(rows.filter((r) => r.status >= 400).length);

  async function act(f: () => Promise<unknown>, after?: (v: unknown) => void) {
    busy = true; error = null;
    try { const v = await f(); after?.(v); await refresh(); } catch (e) { error = String(e); } finally { busy = false; }
  }
  const start = () => act(() => api.trafficStart(), () => { showSetup = false; app.say('capturing: point your browser at the proxy'); });
  const stop = () => act(() => api.trafficStop(), (v) => { const s = v as TrafficSaved | null; app.say(s ? `stopped · saved to Findings: ${s.open} open, ${s.new} new, ${s.resolved} fixed` : 'stopped · nothing in scope was recorded'); app.version++; });
  const save = () => act(() => api.trafficSave(), (v) => { const s = v as TrafficSaved | null; app.say(s ? `saved to Findings: ${s.open} open, ${s.new} new, ${s.resolved} fixed` : 'nothing to save yet'); });
  const clear = () => act(() => api.trafficClear(), () => { rows = []; selected = null; });
  const replay = (id: number) => act(() => api.trafficReplay(id), (v) => { const [s, n] = v as [number, number]; app.say(`replayed: HTTP ${s}, ${n} bytes (rate-limited, audit-logged)`); });
  const savePort = () => act(() => api.trafficSetSettings({ ...status!.settings, port: Number(portInput) }));
  const copy = (s: string) => navigator.clipboard?.writeText(s).then(() => app.say('copied')).catch(() => {});

  const mCls = (m: string) => (m === 'GET' || m === 'HEAD' ? 't-info' : m === 'DELETE' ? 't-bad' : m === 'OPTIONS' ? 't-mute' : 't-acc');
  const sCls = (s: number) => (s < 300 ? 't-good' : s < 400 ? 't-info' : s < 500 ? 't-warn' : 't-bad');
  const size = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
  const time = (iso: string) => new Date(iso).toTimeString().slice(0, 8);
  const sevOf = (s: SevT | null) => s;
</script>

{#if !status}
  <div class="empty">loading…</div>
{:else if setupView}
  <div class="top">
    <h1>Traffic · setup</h1>
    <span class="meta">watch your own browsing of your in-scope websites and find issues in real traffic, including pages behind your login</span>
    {#if !needsSetup}<div class="right"><button class="btn" onclick={() => (showSetup = false)}>Back to capture</button></div>{/if}
  </div>
  {#if error}<div class="sect err" role="alert">✖ {error}</div>{/if}
  <div class="split">
    <section class="pane grow" aria-label="Setup steps">
      <div class="ph"><h2>Four steps, once</h2></div>
      {#snippet step(n: string, title: string, state: string, tone: string, body: string, detail: string, current: boolean)}
        <div style="display:flex;gap:16px;padding:16px;border-bottom:1px solid var(--line);background:{current ? 'var(--surface)' : 'transparent'}">
          <span style="flex:0 0 28px;height:28px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:700;background:{tone === 'good' ? 'var(--ok-bg)' : current ? 'var(--acc)' : 'var(--sel)'};color:{tone === 'good' ? 'var(--good)' : current ? 'var(--acc-ink)' : 'var(--dim)'}">{tone === 'good' ? '✓' : n}</span>
          <div style="flex:1;min-width:0;display:flex;flex-direction:column;gap:6px">
            <div><b style="font-size:15.5px">{title}</b> <span class="t-{tone || 'mute'}" style="font-size:13.5px;margin-left:8px">{state}</span></div>
            <div style="line-height:1.55;color:var(--fg2);white-space:pre-line">{body}</div>
            {#if detail}<div class="mono t-dim" style="font-size:13.5px;white-space:pre-line;overflow-wrap:anywhere">{detail}</div>{/if}
          </div>
        </div>
      {/snippet}
      {@render step('1', 'Create a private certificate', status.ca.exists ? (status.ca.missing_names.length ? `missing ${status.ca.missing_names.join(', ')}` : 'done') : 'not yet', status.ca.exists && !status.ca.missing_names.length ? 'good' : 'warn', 'Made on this computer, just for you. Its private key never leaves it. It only works for the websites in your scope (it is name-constrained to them).', status.ca.exists ? `${status.ca.common_name}\nSHA-256 ${status.ca.fingerprint}\nlimited to: ${status.ca.names.join(', ')}` : '', !status.ca.exists || status.ca.missing_names.length > 0)}
      <div style="padding:0 16px 12px 60px;border-bottom:1px solid var(--line);display:flex;gap:8px">
        <button class="btn {status.ca.exists ? '' : 'primary'}" onclick={() => act(() => api.trafficCreateCa())} disabled={busy || status.running}>{status.ca.exists ? 'Recreate for the current scope' : 'Create certificate'}</button>
      </div>
      {@render step('2', status.platform_can_trust ? 'Trust it on this Mac' : 'Trust it in your browser', status.ca.trusted === true ? 'trusted' : status.ca.trusted === false ? 'not trusted yet' : 'VulnPilot cannot check this here', status.ca.trusted === true ? 'good' : '', status.platform_can_trust ? 'macOS will ask for your password. This lets VulnPilot read HTTPS traffic to your in-scope websites only.' : 'Import the certificate file into your browser\'s certificate settings (Firefox: Settings › Privacy & Security › Certificates › Import).', `file: ${status.ca.path}${status.running ? `\nor download it from http://${status.address}/vulnpilot-ca.pem` : ''}`, status.ca.exists && status.ca.trusted !== true)}
      <div style="padding:0 16px 12px 60px;border-bottom:1px solid var(--line);display:flex;gap:8px">
        {#if status.platform_can_trust}<button class="btn primary" onclick={() => act(() => api.trafficTrustCa())} disabled={busy || !status.ca.exists || status.ca.trusted === true}>Trust certificate…</button>{/if}
        <button class="btn" onclick={() => copy(status!.ca.path)} disabled={!status.ca.exists}>Copy file path</button>
      </div>
      {@render step('3', 'Send your browser through VulnPilot', '', '', 'Easiest: a separate browser profile (or Firefox) with its own proxy setting, so the rest of your computer is untouched. Set both the HTTP and HTTPS proxy to the address below.', `127.0.0.1  port ${status.settings.port}`, false)}
      <div style="padding:0 16px 12px 60px;border-bottom:1px solid var(--line);display:flex;flex-wrap:wrap;gap:8px;align-items:center">
        <button class="btn" onclick={() => copy(`127.0.0.1:${status!.settings.port}`)}>Copy proxy address</button>
        <label class="field" style="width:140px"><span>port</span><input type="text" inputmode="numeric" bind:value={portInput} aria-label="Proxy port" disabled={status.running} /></label>
        <button class="btn" onclick={savePort} disabled={busy || status.running || Number(portInput) === status.settings.port}>Save port</button>
      </div>
      {@render step('4', 'Start capturing and browse your site', status.running ? `capturing on ${status.address}` : '', status.running ? 'good' : '', 'Log in and use your site as normal. Requests appear live; issues found in real responses are saved to Findings for that website when you stop (or press Save).', '', status.ca.exists && status.ca.trusted !== false && !status.running)}
      <div style="padding:0 16px 16px 60px;display:flex;gap:8px">
        {#if status.running}<button class="btn" onclick={() => (showSetup = false)}>Show captured traffic</button>
        {:else}<button class="btn primary" onclick={start} disabled={busy || !status.ca.exists}>Start capturing</button>{/if}
      </div>
    </section>

    <aside class="pane inspector" aria-label="What gets recorded">
      <div class="ph"><h2>What gets recorded</h2></div>
      <div class="sect">
        <span class="lbl">Decrypted and recorded: your scope only</span>
        {#each status.ca.names as n (n)}<span class="mono">{n}</span>{:else}<span class="t-mute">create the certificate first</span>{/each}
        <span class="t-dim" style="font-size:13.5px">Every other site is passed straight through, still encrypted and unrecorded. VulnPilot only counts the connections.</span>
      </div>
      <div class="sect">
        <span class="lbl">Kept</span>
        <dl class="kv"><dt>Captures</dt><dd>{status.settings.retention_days} days</dd><dt>Bodies</dt><dd>up to {status.settings.keep_body_kb} KB each</dd><dt>Secrets</dt><dd>always redacted before saving</dd></dl>
      </div>
      <div class="sect">
        <span class="lbl">Never</span>
        <span class="t-dim">· edits, holds or rewrites a request or response</span>
        <span class="t-dim">· replays anything but a GET (and only through the rate limit and audit log)</span>
        <span class="t-dim">· sends what it captures anywhere</span>
        <span class="t-dim">· relays WebSockets for in-scope sites (pause capture to use them)</span>
      </div>
      <div class="actions">
        {#if !confirmRemove}<button class="btn danger" onclick={() => (confirmRemove = true)} disabled={!status.ca.exists && !rows.length}>Remove everything…</button>
        {:else}
          <span class="t-bad" style="font-size:13.5px;width:100%">Untrust and delete the certificate and delete all captures?</span>
          <button class="btn danger" onclick={() => act(() => api.trafficRemoveAll(), () => { confirmRemove = false; rows = []; selected = null; app.say('certificate removed and captures deleted'); })}>Yes, remove</button>
          <button class="btn" onclick={() => (confirmRemove = false)}>Cancel</button>
        {/if}
      </div>
    </aside>
  </div>
{:else}
<div class="fill">
  <div class="top">
    <h1>traffic</h1>
    {#if status.running}<span class="tag warn" style="display:inline-flex;align-items:center;gap:6px"><span class="dot acc"></span>capturing · proxy {status.address}</span>
    {:else}<span class="tag">paused</span>{/if}
    <span class="meta">read-only · only your in-scope websites are recorded{app.tor?.enabled ? ' · upstream via Tor' : ''}</span>
    <div class="right">
      <label class="field" style="width:220px"><input type="text" bind:value={q} placeholder="Filter method, status, path" aria-label="Filter requests" /></label>
      {#if status.running}<button class="btn" onclick={stop} disabled={busy}>Stop &amp; save</button>{:else}<button class="btn primary" onclick={start} disabled={busy}>Start capturing</button>{/if}
      <button class="btn" onclick={save} disabled={busy || !rows.length}>Save to Findings</button>
      <button class="btn" onclick={clear} disabled={busy || !rows.length}>Clear</button>
      <button class="btn" onclick={() => (showSetup = true)}>Setup</button>
    </div>
  </div>
  {#if error}<div class="sect err" role="alert">✖ {error}</div>{/if}
  {#if status.counters.not_covered.length}<div class="sect t-warn" style="flex:none;display:flex;gap:10px;align-items:center">Not decrypted because the certificate predates them: {status.counters.not_covered.join(', ')}. <button class="btn" style="margin-left:auto" onclick={() => (showSetup = true)}>Recreate certificate</button></div>{/if}

  <div class="stats">
    <div class="stat"><div class="k">Recorded</div><div class="v">{status.counters.recorded}</div><div class="s">in-scope requests</div></div>
    <div class="stat"><div class="k">Websites</div><div class="v">{sites.length}</div><div class="s" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{sites.join(' · ') || 'none yet'}</div></div>
    <div class="stat"><div class="k">Errors</div><div class="v" class:t-warn={errors > 0}>{errors}</div><div class="s">4xx / 5xx</div></div>
    <div class="stat"><div class="k">Issues</div><div class="v" class:t-acc={status.counters.issues > 0}>{status.counters.issues}</div><div class="s">in recorded responses</div></div>
    <div class="stat"><div class="k">Passed through</div><div class="v t-dim">{status.counters.passed_through}</div><div class="s">{status.counters.other_sites} other sites · not recorded</div></div>
    <div class="stat"><div class="k">Certificate</div><div class="v" class:t-good={status.ca.trusted === true} class:t-warn={status.ca.trusted === false} style="font-size:17px">{status.ca.trusted === true ? 'trusted' : status.ca.trusted === false ? 'not trusted' : status.ca.exists ? 'created' : 'missing'}</div></div>
  </div>

  <div class="fbar" role="group" aria-label="Filters">
    <button class="chip" class:on={siteFilter === 'all'} onclick={() => (siteFilter = 'all')}>all in scope</button>
    {#each sites as s (s)}<button class="chip mono" class:on={siteFilter === s} onclick={() => (siteFilter = s)}>{s}</button>{/each}
    <span class="sep"></span>
    {#each [['all', 'everything'], ['api', 'API / JSON'], ['documents', 'pages'], ['errors', 'errors'], ['issues', 'with issues']] as [k, l] (k)}
      <button class="chip" class:on={kind === k} aria-pressed={kind === k} onclick={() => (kind = k as typeof kind)}>{l}</button>
    {/each}
    <span class="grow"></span><label class="chip" class:on={follow}><input type="checkbox" bind:checked={follow} style="margin:0" />follow</label>
  </div>

    <section class="tblzone scroll" aria-label="Requests" bind:this={listBox}>
      <div>
        <table class="tbl fixed">
          <colgroup><col style="width:52px" /><col style="width:74px" /><col style="width:70px" /><col style="width:58px" /><col style="width:20%" /><col /><col style="width:64px" /><col style="width:76px" /><col style="width:60px" /><col style="width:90px" /></colgroup>
          <thead><tr><th>#</th><th>Time</th><th>Method</th><th>Status</th><th>Site</th><th>Path</th><th>Type</th><th class="num">Size</th><th class="num">ms</th><th>Issues</th></tr></thead>
          <tbody>
            {#each shown as r (r.id)}
              <tr class="click" class:sel={selected === r.id} onclick={() => { selected = r.id; follow = false; }}>
                <td class="mono t-mute">{r.id}</td>
                <td class="mono t-mute nw">{time(r.at)}</td>
                <td class="mono {mCls(r.method)}">{r.method}</td>
                <td class="mono {sCls(r.status)}">{r.status}</td>
                <td class="mono t-dim ell">{r.site}</td>
                <td class="mono ell" title={r.path}>{r.path}</td>
                <td class="t-dim">{r.kind}</td>
                <td class="num mono t-dim nw">{size(r.size)}</td>
                <td class="num mono t-dim">{r.duration_ms}</td>
                <td>{#if r.worst}<Sev sev={sevOf(r.worst)!} />{#if r.issues > 1}<span class="t-mute" style="font-size:12.5px"> +{r.issues - 1}</span>{/if}{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if !shown.length}<div class="empty" style="padding:24px 16px">{rows.length ? 'Nothing matches these filters.' : status.running ? `Waiting for requests. Point your browser's HTTP and HTTPS proxy at ${status.address} and open one of your in-scope websites.` : 'Press Start capturing, then browse your site through the proxy.'}</div>{/if}
      </div>
    </section>

    <section class="dock" style="display:flex;flex-direction:column;grid-template-columns:none;overflow:auto" aria-label="Request detail">
      {#if entry}
        {@const x = entry}
        <div class="sect">
          <div style="display:flex;gap:8px;align-items:baseline;flex-wrap:wrap"><b class="mono {mCls(x.method)}">{x.method}</b><span class="mono {sCls(x.status)}">{x.status}</span><span class="t-mute" style="font-size:13.5px">{x.duration_ms} ms · {size(x.resp_size)} · {time(x.at)}</span></div>
          <div class="mono" style="overflow-wrap:anywhere">{x.scheme}://{x.host}{x.port === 443 || x.port === 80 ? '' : `:${x.port}`}{x.path}</div>
          <div class="chips">
            <button class="btn primary" onclick={() => replay(x.id)} disabled={busy || x.method !== 'GET'} title={x.method === 'GET' ? 'Send this GET once more, without your cookies' : 'Only GET requests can be replayed'}>Replay (GET only)</button>
            <button class="btn" onclick={() => copy(`curl '${x.scheme}://${x.host}${x.port === 443 || x.port === 80 ? '' : `:${x.port}`}${x.path}'${x.method !== 'GET' ? ` -X ${x.method}` : ''}`)}>Copy as curl (no cookies)</button>
          </div>
        </div>
        <div role="tablist" aria-label="Detail" style="display:flex;gap:2px;padding:0 12px;border-bottom:1px solid var(--line)">
          {#each [['overview', 'Overview'], ['request', 'Request'], ['response', 'Response'], ['issues', `Issues · ${x.issues.length}`]] as [k, l] (k)}
            <button role="tab" aria-selected={tab === k} onclick={() => (tab = k as typeof tab)} style="min-height:38px;padding:0 10px;border:0;border-bottom:2px solid {tab === k ? 'var(--acc)' : 'transparent'};background:transparent;color:{tab === k ? 'var(--fg)' : 'var(--dim)'};font-weight:500">{l}</button>
          {/each}
        </div>
        <div style="flex:1;overflow:auto">
          {#if tab === 'overview'}
            <div class="sect"><dl class="kv">
              <dt>Site</dt><dd class="mono">{x.host}{x.port === 443 || x.port === 80 ? '' : `:${x.port}`}</dd><dt>Scheme</dt><dd>{x.scheme}</dd><dt>Type</dt><dd>{x.kind}</dd>
              <dt>Status</dt><dd>{x.status}</dd><dt>Size</dt><dd>{size(x.resp_size)}</dd><dt>Time</dt><dd>{x.duration_ms} ms</dd><dt>Seen</dt><dd>{new Date(x.at).toLocaleString()}</dd>
            </dl></div>
            <div class="sect t-mute" style="font-size:13.5px">This request was made by your browser. VulnPilot only watched it; it was relayed unchanged.</div>
          {:else if tab === 'request' || tab === 'response'}
            {@const hs = tab === 'request' ? x.req_headers : x.resp_headers}
            {@const body = tab === 'request' ? x.req_body : x.resp_body}
            <div class="ph"><h2>{tab === 'request' ? 'Request' : 'Response'} headers</h2><span class="hint">credentials shown as [redacted]</span></div>
            <table class="tbl" style="font-size:13.5px"><tbody>
              {#each hs as [k, v], i (i)}<tr><td class="mono t-dim nw" style="width:40%">{k}</td><td class="mono" style="overflow-wrap:anywhere">{v}</td></tr>{/each}
            </tbody></table>
            <div class="ph"><h2>Body</h2>{#if tab === 'response' && x.body_note}<span class="hint">{x.body_note}</span>{/if}</div>
            {#if body}<pre class="code" style="margin:0 16px 16px;max-height:none">{body}</pre>{:else}<div class="empty">{tab === 'response' && x.body_note ? x.body_note : 'no body'}</div>{/if}
          {:else}
            {#each x.issues as i, n (n)}
              <div class="sect">
                <div style="display:flex;gap:8px;align-items:baseline"><Sev sev={i.severity} /><b>{i.title}</b></div>
                <div style="color:var(--fg2);line-height:1.5">{i.detail}</div>
                <div class="t-dim" style="line-height:1.5"><b style="color:var(--fg)">Fix:</b> {i.fix}</div>
                {#if i.per_site}<span class="t-mute" style="font-size:12.5px">site-wide: saved once for the whole website</span>{/if}
              </div>
            {:else}<div class="empty">No issues in this exchange.</div>{/each}
          {/if}
        </div>
      {:else}
        <div class="ph"><h2>Seen in this session · {status.counters.issues}</h2><button class="btn" onclick={() => { app.site = 'all'; app.go('findings'); }}>To Findings →</button></div>
        <div style="flex:1;overflow:auto">
          {#each issueRows as r (r.id)}
            <button class="item" style="flex-direction:row;gap:10px;align-items:baseline" onclick={() => { selected = r.id; tab = 'issues'; follow = false; }}>
              {#if r.worst}<Sev sev={r.worst} />{/if}<span style="flex:1;min-width:0" class="mono">{r.method} {r.path}<span class="sub">{r.site} · {r.issues} issue(s)</span></span>
            </button>
          {:else}<div class="empty">Issues found in real responses show up here.</div>{/each}
        </div>
        <div class="sect t-dim" style="font-size:13.5px;border-top:1px solid var(--line);border-bottom:0;display:block;padding-bottom:72px"><p style="margin:0;line-height:1.5"><b style="color:var(--fg)">{status.counters.passed_through}</b> connections to <b style="color:var(--fg)">{status.counters.other_sites}</b> other sites passed straight through: not decrypted, not recorded. Captures are kept {status.settings.retention_days} days.</p></div>
      {/if}
    </section>
</div>
{/if}
