<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import type { ReconReport, ReconTool, TargetRow } from '../lib/types';
  import Cmd from '../components/Cmd.svelte';
  import Pane from '../components/Pane.svelte';
  import Empty from '../components/Empty.svelte';

  const TOOLS: { id: ReconTool; label: string; hint: string }[] = [
    { id: 'dns', label: 'dns', hint: 'A/AAAA, CNAME, NS, MX, TXT, CAA, SOA, SPF, DMARC' },
    { id: 'http', label: 'http', hint: 'home page, redirect chain, headers, tech, cookie names' },
    { id: 'files', label: 'files', hint: 'robots.txt, sitemap.xml, security.txt' },
    { id: 'methods', label: 'methods', hint: 'one OPTIONS request (advertised methods are listed, never tested)' },
  ];

  let targets = $state<TargetRow[]>([]);
  let host = $state('');
  let picked = $state<Record<ReconTool, boolean>>({ dns: true, http: true, files: true, methods: true });
  let busy = $state(false);
  let report = $state<ReconReport | null>(null);
  let error = $state<string | null>(null);

  $effect(() => {
    app.version;
    api.targets().then((t) => { targets = t; if (app.reconHost) { host = app.reconHost; app.reconHost = null; } else if (!host && t.length) host = t[0].host; }).catch((e) => (error = String(e)));
  });

  async function run() {
    busy = true; error = null; report = null;
    try { report = await api.runRecon(host, TOOLS.filter((t) => picked[t.id]).map((t) => t.id)); }
    catch (e) { error = String(e); }
    finally { busy = false; }
  }
  const any = $derived(TOOLS.some((t) => picked[t.id]));
</script>

<Cmd text="vulnpilot-cli recon --host …" />

<div class="hint">Read-only information gathering. Same scope check, ownership gate, rate limit and audit log as a scan. No brute-forcing, port scanning or third-party lookups.</div>

<Pane title="RECON TOOLS" grow="1 1 auto">
  <div class="chips" style="margin-bottom:10px">
    <select bind:value={host} aria-label="Host" style="background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:5px 8px" disabled={busy}>
      {#each targets as t (t.host)}<option value={t.host}>{t.host}</option>{/each}
    </select>
    <button class="btn" onclick={run} disabled={busy || !host || !any}>{busy ? 'running…' : '▶ run recon'}</button>
  </div>
  <div class="chips">
    {#each TOOLS as t (t.id)}
      <label class="chip" class:on={picked[t.id]} title={t.hint} style="cursor:pointer">
        <input type="checkbox" bind:checked={picked[t.id]} disabled={busy} style="margin:0" />{t.label}
      </label>
    {/each}
  </div>
</Pane>

{#if error}<Empty text={error} error />{/if}

{#if report}
  {@const r = report}
  <div class="row">
    {#if r.dns}
      <Pane title="DNS">
        {#each [['addresses', r.dns.addresses], ['cname', r.dns.cname], ['ns', r.dns.ns], ['mx', r.dns.mx], ['caa', r.dns.caa], ['soa', r.dns.soa], ['txt', r.dns.txt]] as [label, vals] (label)}
          {#if (vals as string[]).length}<div class="kv" style="align-items:flex-start"><span class="dim">{label}</span><span style="text-align:right;overflow-wrap:anywhere">{#each vals as string[] as v}<div>{v}</div>{/each}</span></div>{/if}
        {/each}
        <div class="kv"><span class="dim">spf</span><span class={r.dns.spf ? 'g' : 'a'}>{r.dns.spf ? 'present' : 'missing'}</span></div>
        <div class="kv"><span class="dim">dmarc</span><span class={r.dns.dmarc ? 'g' : 'a'}>{r.dns.dmarc ?? 'missing'}</span></div>
        {#each r.dns.errors as er}<div class="hint err" style="overflow-wrap:anywhere">✖ {er}</div>{/each}
      </Pane>
    {/if}
    {#if r.http}
      <Pane title="HTTP">
        {#each r.http.chain as h (h.url)}
          <div style="overflow-wrap:anywhere"><span class={h.status < 300 ? 'g' : h.status < 400 ? 'b' : 'a'}>{h.status}</span> {h.url}{#if h.location}{" "}<span class="dim">→ {h.location}</span>{/if}{#if h.note}{" "}<span class="a">[{h.note}]</span>{/if}</div>
        {/each}
        {#each [['title', r.http.title], ['server', r.http.server], ['powered-by', r.http.powered_by], ['type', r.http.content_type]] as [k, v] (k)}
          {#if v}<div class="kv"><span class="dim">{k}</span><span style="overflow-wrap:anywhere;text-align:right">{v}</span></div>{/if}
        {/each}
        {#if r.http.technologies.length}<div class="hint" style="margin-top:8px">TECHNOLOGY</div>{#each r.http.technologies as x}<div style="overflow-wrap:anywhere">{x}</div>{/each}{/if}
        {#if r.http.cookies.length}<div class="kv"><span class="dim">cookies</span><span>{r.http.cookies.join(', ')}</span></div>{/if}
        <div class="kv"><span class="dim">security headers</span><span class="g" style="text-align:right">{r.http.security_headers.join(', ') || 'none'}</span></div>
        {#each r.http.errors as er}<div class="hint err" style="overflow-wrap:anywhere">✖ {er}</div>{/each}
      </Pane>
    {/if}
  </div>
  <div class="row">
    {#if r.files.length}
      <Pane title="WELL-KNOWN FILES">
        {#each r.files as f (f.path)}
          <div style="margin-bottom:8px"><span class={f.found ? 'g' : 'dim'}>{f.found ? '✓' : '·'}</span> {f.path} <span class="dim">{f.status ?? 'error'}</span>
            {#each f.summary as s}<div class="dim" style="padding-left:18px;overflow-wrap:anywhere">{s}</div>{/each}
          </div>
        {/each}
      </Pane>
    {/if}
    {#if r.methods}
      <Pane title="HTTP METHODS">
        <div class="kv"><span class="dim">allow</span><span>{r.methods.allow.join(', ') || 'not disclosed'}</span></div>
        {#if r.methods.risky.length}<div class="a">advertised state-changing: {r.methods.risky.join(', ')} <span class="hint">(not tested)</span></div>{/if}
        {#each r.methods.errors as er}<div class="hint err">✖ {er}</div>{/each}
      </Pane>
    {/if}
  </div>
  {#if r.stopped}<div class="a">(stopped early)</div>{/if}
{/if}
