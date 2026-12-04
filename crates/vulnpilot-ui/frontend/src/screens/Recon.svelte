<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import type { IntelReport, ReconReport, ReconTool, TargetRow } from '../lib/types';
  import Sev from '../components/Sev.svelte';

  const TOOLS: { id: ReconTool; label: string; hint: string }[] = [
    { id: 'dns', label: 'DNS', hint: 'A/AAAA, CNAME, NS, MX, TXT, CAA, SOA, SPF, DMARC, MTA-STS, TLS-RPT, BIMI' },
    { id: 'http', label: 'HTTP', hint: 'redirect chain, server, technology, CDN/WAF, cookies' },
    { id: 'tls', label: 'TLS', hint: 'certificate: issuer, names covered, expiry, key' },
    { id: 'headers', label: 'Headers', hint: 'security headers graded A to F' },
    { id: 'page', label: 'Page', hint: 'forms, scripts, third parties, links (listed, never fetched)' },
    { id: 'files', label: 'Files', hint: 'robots.txt, sitemap.xml, security.txt, humans.txt, openid-configuration' },
    { id: 'methods', label: 'Methods', hint: 'one OPTIONS request; advertised methods are never tried' },
    { id: 'email', label: 'Email', hint: 'SPF lookup count (10 limit), DMARC policy strength, DKIM selectors' },
    { id: 'apispec', label: 'API spec', hint: 'exposed OpenAPI/Swagger docs and GraphQL introspection' },
    { id: 'takeover', label: 'Takeover', hint: 'dangling CNAME pointing at an unclaimed provider resource' },
    { id: 'js', label: 'JavaScript', hint: 'old libraries, leaked secrets (redacted), API endpoints in your scripts' },
    { id: 'cors', label: 'CORS', hint: 'Origin probes: arbitrary, null, look-alike domains and plain http; reads Access-Control-* only' },
    { id: 'favicon', label: 'Favicon', hint: 'icon hash (Shodan style) for finding the same site or product elsewhere' },
  ];

  let targets = $state<TargetRow[]>([]);
  let picked = $state<Record<ReconTool, boolean>>({ dns: true, http: true, tls: true, headers: true, page: true, files: true, methods: true, email: true, apispec: true, takeover: true, js: true, cors: true, favicon: true });
  let busy = $state(false);
  let reports = $state<Record<string, { r: ReconReport; at: string; ms: number }>>({});
  let error = $state<string | null>(null);

  $effect(() => { app.version; api.targets().then((t) => (targets = t)).catch((e) => (error = String(e))); });
  const host = $derived(app.reconSite && targets.some((t) => t.host === app.reconSite) ? app.reconSite : targets[0]?.host ?? null);
  const current = $derived(host ? reports[host] ?? null : null);
  const r = $derived(current?.r ?? null);
  const any = $derived(TOOLS.some((t) => picked[t.id]));

  async function run() {
    if (!host) return;
    busy = true; error = null;
    const t0 = performance.now();
    try {
      const res = await api.runRecon(host, TOOLS.filter((t) => picked[t.id]).map((t) => t.id));
      reports = { ...reports, [host]: { r: res, at: new Date().toTimeString().slice(0, 5), ms: Math.round(performance.now() - t0) } };
    } catch (e) { error = String(e); }
    finally { busy = false; }
  }
  let intel = $state<Record<string, IntelReport>>({});
  let intelBusy = $state(false);
  const rec = $derived(host ? intel[host] ?? null : null);
  async function lookup() {
    if (!host) return;
    intelBusy = true;
    try { intel = { ...intel, [host]: await api.intelRun(host, []) }; } catch (e) { error = String(e); } finally { intelBusy = false; }
  }
  const verdictCls = (v: string) => (v === 'reflected' ? 't-bad' : v === 'wildcard' ? 't-warn' : 't-good');
  const gradeCls = (g: string) => (g === 'A' || g === 'B' ? 't-good' : g === 'C' ? 't-warn' : 't-bad');
  const statusCls = (s: string) => (s === 'good' ? 't-good' : s === 'missing' ? 't-bad' : s === 'weak' ? 't-warn' : 't-mute');
  const dnsRows = $derived(r?.dns ? ([
    ['A / AAAA', r.dns.addresses.join(' · ')], ['CNAME', r.dns.cname.join(' · ')], ['NS', r.dns.ns.join(' · ')], ['MX', r.dns.mx.join(' · ')],
    ['CAA', r.dns.caa.join(' · ')], ['SOA', r.dns.soa.join(' ')], ['TXT', r.dns.txt.join('\n')],
  ] as [string, string][]) : []);
  const mail = $derived(r?.dns ? ([
    ['SPF', r.dns.spf, r.dns.spf ? (r.dns.spf.includes('-all') ? 'strict' : r.dns.spf.includes('~all') ? 'soft fail' : 'permissive') : 'missing: anyone can send as this domain'],
    ['DMARC', r.dns.dmarc, r.dns.dmarc ? (/p=reject/i.test(r.dns.dmarc) ? 'enforced (reject)' : /p=quarantine/i.test(r.dns.dmarc) ? 'enforced (quarantine)' : 'monitor only') : 'missing'],
    ['MTA-STS', r.dns.mta_sts, r.dns.mta_sts ? 'published' : 'not published'],
    ['TLS-RPT', r.dns.tls_rpt, r.dns.tls_rpt ? 'published' : 'not published'],
    ['BIMI', r.dns.bimi, r.dns.bimi ? 'published' : 'not published'],
  ] as [string, string | null, string][]) : []);
  const mailCls = (note: string) => (/missing/.test(note) ? 't-bad' : /monitor|soft|permissive|not published/.test(note) ? 't-warn' : 't-good');
</script>

<div class="fill">
  <div class="top">
    <h1>recon<span class="dim">· {host ?? 'no website'}</span></h1>
    {#if current}<span class="tag">ran {current.at} · {(current.ms / 1000).toFixed(1)}s{r?.stopped ? ' · stopped early' : ''}</span>{/if}
    <div class="right">
      <button class="btn" onclick={lookup} disabled={intelBusy || !host} title="Asks crt.sh, the Wayback Machine and Common Crawl about this domain. Contacts those third parties, not your servers.">{intelBusy ? 'asking…' : '⌕ public records'}</button>
      <button class="btn primary" onclick={run} disabled={busy || !host || !any}>{busy ? 'running…' : current ? '▶ run again' : '▶ run recon'}</button>
    </div>
  </div>
  <div class="fbar" role="group" aria-label="Recon options">
    <select class="field sitepick" value={host ?? ''} onchange={(e) => (app.reconSite = (e.currentTarget as HTMLSelectElement).value)} aria-label="Website">
      {#each targets as t (t.host)}<option value={t.host}>{t.host}{reports[t.host] ? ` · ran ${reports[t.host].at}` : ''}</option>{/each}
    </select>
    <span class="sep"></span>
    {#each TOOLS as t (t.id)}<label class="chip" class:on={picked[t.id]} title={t.hint}><input type="checkbox" bind:checked={picked[t.id]} disabled={busy} style="margin:0" />{t.label}</label>{/each}
  </div>
  <div class="t-mute" style="padding:6px 18px;border-bottom:1px solid var(--line);font-size:11.5px">Read-only. Same scope check, ownership gate, rate limit and audit log as a scan. One request to the home page feeds HTTP, TLS, Headers and Page. Names and paths it finds are listed, never contacted.{host && targets.find((t) => t.host === host)?.exposure === 'internal' && app.tor?.enabled ? ' Internal host: not reachable over Tor.' : ''}</div>
  <div class="scroll tblzone">
    {#if error}<div class="empty err">✖ {error}</div>{/if}
    {#if rec}
      <section style="border-bottom:1px solid var(--line);flex:none" aria-labelledby="intel">
        <div class="ph"><h2 id="intel">Public records · {rec.domain}</h2><span class="hint">from third-party archives; nothing listed here was contacted</span></div>
        <div class="chips" style="padding:8px 18px 0">{#each rec.sources as s (s.source)}<span class="tag {s.ok ? '' : 'warn'}" title={s.error ?? ''}>{s.label} · {s.ok ? `${s.count} entries` : 'failed'}</span>{/each}</div>
        {#each rec.findings as f, i (i)}
          <div style="display:flex;gap:10px;align-items:baseline;padding:8px 18px;border-top:1px solid var(--line2)">
            <Sev sev={f.severity} />
            <div style="flex:1;min-width:0"><b>{f.title}</b><div class="t-dim" style="font-size:12px;overflow-wrap:anywhere">{f.evidence.note}</div>{#if f.evidence.snippet}<pre class="code" style="margin:4px 0 0;max-height:120px;overflow:auto">{f.evidence.snippet}</pre>{/if}</div>
          </div>
        {:else}<div class="t-good" style="padding:8px 18px">✓ Nothing notable in the public records.</div>{/each}
        {#if rec.urls.length}<details style="padding:6px 18px 10px"><summary class="t-mute" style="cursor:pointer">{rec.urls.length} archived URL(s) (sensitive-looking first)</summary>
          <table class="tbl fixed" style="font-size:12px;margin-top:6px"><colgroup><col /><col style="width:60px" /><col style="width:110px" /></colgroup><tbody>
            {#each rec.urls.slice(0, 100) as u, i (i)}<tr class:hot={!!u.why}><td class="mono ell" title="{u.url}{u.why ? ' — ' + u.why : ''}">{u.url}</td><td class="t-dim">{u.status ?? '?'}</td><td class="t-mute">{u.source}</td></tr>{/each}
          </tbody></table></details>{/if}
      </section>
    {/if}
    {#if !r && !error}<div class="empty" style="padding:32px 16px">{busy ? 'Running…' : 'Choose the tools above and press Run recon.'}</div>{/if}

    {#if r && r.findings.length}
      <div style="border-bottom:1px solid var(--line);background:color-mix(in srgb, var(--bad) 7%, var(--panel))">
        <div class="ph" style="background:transparent"><h2>Issues found · {r.findings.length}</h2><span class="hint">these deeper tools report findings, not just facts</span></div>
        {#each r.findings as f, i (i)}
          <div style="display:flex;gap:10px;align-items:baseline;padding:8px 16px;border-top:1px solid var(--line2)">
            <Sev sev={f.severity} />
            <div style="flex:1;min-width:0">
              <div><b>{f.title}</b> <span class="t-mute mono" style="font-size:12px">{f.host}{f.endpoint}</span></div>
              <div class="t-dim" style="font-size:12px;overflow-wrap:anywhere">{f.evidence.note}</div>
              {#if f.evidence.snippet}<div class="mono t-mute" style="font-size:11px;overflow-wrap:anywhere">{f.evidence.snippet}</div>{/if}
              <div class="t-dim" style="font-size:12px">Fix: {f.remediation}</div>
            </div>
          </div>
        {/each}
      </div>
    {/if}

    {#if r}
      <div style="flex:1;display:grid;grid-template-columns:repeat(auto-fit,minmax(400px,1fr));align-content:start">
        {#if r.dns}
          <section class="pane" style="border-right:1px solid var(--line);border-bottom:1px solid var(--line)" aria-labelledby="dns">
            <div class="ph"><h2 id="dns">DNS</h2><span class="hint">{r.tools.includes('dns') && app.tor?.enabled ? 'over Tor (DNS-over-HTTPS)' : 'system resolver'}</span></div>
            <table class="tbl" style="font-size:12px"><tbody>
              {#each dnsRows as [k, v] (k)}<tr><th scope="row" style="position:static;width:90px;background:transparent">{k}</th><td class="mono" style="white-space:pre-line;color:var(--fg2)">{v || '–'}</td></tr>{/each}
            </tbody></table>
            <div class="ph" style="border-top:1px solid var(--line)"><h2>Mail security</h2></div>
            <table class="tbl" style="font-size:12px"><tbody>
              {#each mail as [k, v, note] (k)}<tr><th scope="row" style="position:static;width:90px;background:transparent">{k}</th><td class="mono" style="color:var(--fg2)">{v ?? '–'}</td><td class="nw {mailCls(note)}" style="text-align:right">{note}</td></tr>{/each}
            </tbody></table>
            {#each r.dns.errors as e}<div class="t-warn" style="padding:4px 16px;font-size:12px">{e}</div>{/each}
          </section>
        {/if}

        {#if r.http}
          <section class="pane" style="border-bottom:1px solid var(--line)" aria-labelledby="http">
            <div class="ph"><h2 id="http">HTTP</h2><span class="hint">{r.http.chain.length} hop(s){r.http.status ? ` · final ${r.http.status}` : ''}</span></div>
            <div class="mono" style="padding:8px 16px;font-size:12px;line-height:1.8;border-bottom:1px solid var(--line2)">
              {#each r.http.chain as h (h.url)}<div style="overflow-wrap:anywhere"><span class={h.status < 300 ? 't-good' : h.status < 400 ? 't-info' : 't-warn'}>{h.status}</span> {h.url}{#if h.location}<span class="t-mute"> → {h.location}</span>{/if}{#if h.note}<span class="t-warn"> [{h.note}]</span>{/if}</div>{/each}
            </div>
            <dl class="kv" style="padding:10px 16px">
              {#if r.http.title}<dt>Title</dt><dd>{r.http.title}</dd>{/if}
              {#if r.http.server}<dt>Server</dt><dd class="mono">{r.http.server}</dd>{/if}
              {#if r.http.powered_by}<dt>Powered by</dt><dd class="mono">{r.http.powered_by}</dd>{/if}
              {#if r.http.content_type}<dt>Type</dt><dd class="mono">{r.http.content_type}</dd>{/if}
              <dt>CDN / WAF</dt><dd>{r.http.edge.join(', ') || 'none recognised'}</dd>
              <dt>Technology</dt><dd>{#each r.http.technologies as t}<div>{t}</div>{:else}none recognised{/each}</dd>
            </dl>
            {#if r.http.cookie_flags.length}
              <div class="ph" style="border-top:1px solid var(--line)"><h2>Cookies</h2><span class="hint">names and flags only, values are never kept</span></div>
              <table class="tbl" style="font-size:12px"><thead><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Kind</th></tr></thead><tbody>
                {#each r.http.cookie_flags as c (c.name)}<tr><td class="mono">{c.name}</td><td class={c.secure ? 't-good' : 't-bad'}>{c.secure ? 'yes' : 'no'}</td><td class={c.http_only ? 't-good' : 't-warn'}>{c.http_only ? 'yes' : 'no'}</td><td class={c.same_site ? '' : 't-warn'}>{c.same_site ?? 'not set'}</td><td class="t-dim">{c.persistent ? 'persistent' : 'session'}</td></tr>{/each}
              </tbody></table>
            {/if}
            {#each r.http.errors as e}<div class="t-warn" style="padding:4px 16px;font-size:12px">{e}</div>{/each}
          </section>
        {/if}

        {#if r.tls}
          <section class="pane" style="border-right:1px solid var(--line);border-bottom:1px solid var(--line)" aria-labelledby="tls">
            <div class="ph"><h2 id="tls">TLS certificate</h2>{#if !r.tls.errors.length}<span class="hint {r.tls.days_left < 21 ? 't-bad' : r.tls.days_left < 45 ? 't-warn' : 't-good'}">{r.tls.days_left < 0 ? `expired ${-r.tls.days_left} days ago` : `expires in ${r.tls.days_left} days`}</span>{/if}</div>
            {#if r.tls.errors.length}{#each r.tls.errors as e}<div class="empty">{e}</div>{/each}
            {:else}
              <dl class="kv" style="padding:10px 16px">
                <dt>Subject</dt><dd class="mono">{r.tls.subject}</dd>
                <dt>Issuer</dt><dd class="mono">{r.tls.issuer}</dd>
                <dt>Valid</dt><dd>{r.tls.not_before} → {r.tls.not_after}</dd>
                <dt>Key</dt><dd>{r.tls.key} · {r.tls.signature}</dd>
                <dt>Covers host</dt><dd class={r.tls.name_match ? 't-good' : 't-bad'}>{r.tls.name_match ? 'yes' : 'no'}</dd>
                <dt>Serial</dt><dd class="mono" style="font-size:11px">{r.tls.serial}</dd>
              </dl>
              {#if r.tls.warnings.length}<div style="padding:0 16px 8px">{#each r.tls.warnings as w}<div class="t-warn">⚠ {w}</div>{/each}</div>{/if}
              <div class="ph" style="border-top:1px solid var(--line)"><h2>Names on the certificate · {r.tls.sans.length}</h2><span class="hint">listed only, never contacted</span></div>
              <div class="mono" style="padding:8px 16px;font-size:12px;display:flex;flex-wrap:wrap;gap:6px">{#each r.tls.sans as n (n)}<span class="tag mono">{n}</span>{/each}</div>
            {/if}
          </section>
        {/if}

        {#if r.headers}
          <section class="pane" style="border-bottom:1px solid var(--line)" aria-labelledby="hdr">
            <div class="ph"><h2 id="hdr">Security headers</h2><span class="hint">grade <b class={gradeCls(r.headers.grade)} style="font-size:16px">{r.headers.grade}</b></span></div>
            <table class="tbl" style="font-size:12px"><tbody>
              {#each r.headers.checks as c (c.name)}
                <tr><td class="mono nw">{c.name}</td><td class="nw {statusCls(c.status)}">{c.status}</td><td><span class="t-dim">{c.note}</span>{#if c.value}<span class="sub mono" style="overflow-wrap:anywhere">{c.value}</span>{/if}</td></tr>
              {/each}
            </tbody></table>
          </section>
        {/if}

        {#if r.page}
          <section class="pane" style="border-right:1px solid var(--line);border-bottom:1px solid var(--line)" aria-labelledby="pg">
            <div class="ph"><h2 id="pg">Page map</h2><span class="hint">{r.page.forms.length} forms · {r.page.scripts.length} scripts · {r.page.internal_links} internal links</span></div>
            {#each r.page.notes as n}<div class="t-warn" style="padding:6px 16px;font-size:12px;border-bottom:1px solid var(--line2)">⚠ {n}</div>{/each}
            {#if r.script_changes.length}
              <div style="padding:6px 16px;border-bottom:1px solid var(--line2)">
                <span class="lbl">Changes since last recon</span>
                {#each r.script_changes as c, i (i)}
                  <div class="mono" style="font-size:12px;overflow-wrap:anywhere">
                    {#if c.kind === 'added'}<span class="t-bad">+ new {c.third_party ? 'third-party' : 'same-site'}</span> {c.src}{#if !c.integrity}<span class="t-warn"> · no integrity</span>{/if}
                    {:else if c.kind === 'integrity_lost'}<span class="t-warn">! lost integrity</span> {c.src}
                    {:else}<span class="t-mute">− removed</span> {c.src}{/if}
                  </div>
                {/each}
              </div>
            {/if}
            {#if r.page.forms.length}
              <table class="tbl" style="font-size:12px"><thead><tr><th>Form action</th><th>Method</th><th>Inputs</th><th>Kind</th></tr></thead><tbody>
                {#each r.page.forms as f, i (i)}<tr><td class="mono">{f.action}</td><td>{f.method}</td><td>{f.inputs}</td><td class={f.password ? 't-acc' : 't-dim'}>{[f.password ? 'login' : '', f.file_upload ? 'file upload' : ''].filter(Boolean).join(', ') || 'other'}</td></tr>{/each}
              </tbody></table>
            {/if}
            {#if r.page.scripts.length}
              <table class="tbl" style="font-size:12px"><thead><tr><th>Script</th><th>Origin</th><th>Integrity</th></tr></thead><tbody>
                {#each r.page.scripts as s, i (i)}<tr><td class="mono" style="overflow-wrap:anywhere">{s.src}</td><td class={s.third_party ? 't-acc' : 't-dim'}>{s.third_party ? 'third party' : 'same site'}</td><td class={s.integrity ? 't-good' : s.third_party ? 't-warn' : 't-mute'}>{s.integrity ? 'yes' : 'no'}</td></tr>{/each}
              </tbody></table>
            {/if}
            <div class="sect" style="border-bottom:0">
              <span class="lbl">Other sites referenced · {r.page.external_hosts.length}</span>
              <div style="display:flex;flex-wrap:wrap;gap:6px">{#each r.page.external_hosts as h (h)}<span class="tag mono">{h}</span>{:else}<span class="t-mute">none</span>{/each}</div>
              <span class="lbl" style="margin-top:6px">Linked paths · {r.page.internal_paths.length}</span>
              <div class="mono t-dim" style="font-size:12px;line-height:1.7">{r.page.internal_paths.join('  ')}</div>
            </div>
          </section>
        {/if}

        {#if r.files.length || r.methods}
          <section class="pane" style="border-bottom:1px solid var(--line)" aria-labelledby="fl">
            <div class="ph"><h2 id="fl">Well-known files &amp; methods</h2><span class="hint">paths found here are never fetched</span></div>
            {#each r.files as f (f.path)}
              <div style="padding:8px 16px;border-bottom:1px solid var(--line2);font-size:12px">
                <div style="display:flex;gap:8px;align-items:baseline"><span class={f.found ? 't-good' : 't-mute'}>{f.found ? '✓' : '·'}</span><span class="mono">{f.path}</span><span class="t-mute">{f.status ?? 'error'}</span></div>
                {#if f.summary.length}<div class="mono t-dim" style="padding-left:18px;margin-top:3px;font-size:11px;line-height:1.6">{#each f.summary as s}<div style="overflow-wrap:anywhere">{s}</div>{/each}</div>{/if}
              </div>
            {/each}
            {#if r.methods}
              <div class="sect" style="border-bottom:0">
                <span class="lbl">Allowed methods (OPTIONS)</span>
                <div class="chips">{#each r.methods.allow as m (m)}<span class="tag mono {r.methods.risky.includes(m) ? 'warn' : ''}">{m}</span>{:else}<span class="t-mute">not disclosed</span>{/each}</div>
                {#if r.methods.risky.length}<span class="t-warn" style="font-size:12px">{r.methods.risky.join(', ')} advertised: VulnPilot lists it but never tries it. Check it should be enabled.</span>{/if}
              </div>
            {/if}
          </section>
        {/if}

        {#if r.email}
          <section class="pane" style="border-right:1px solid var(--line);border-bottom:1px solid var(--line)" aria-labelledby="em">
            <div class="ph"><h2 id="em">Email authentication</h2><span class="hint">DNS only</span></div>
            <dl class="kv" style="padding:10px 16px">
              <dt>SPF</dt><dd class="mono" style="overflow-wrap:anywhere">{r.email.spf ?? '— none —'}</dd>
              {#if r.email.spf}<dt>Lookups</dt><dd class={r.email.spf_lookups > 10 ? 't-bad' : r.email.spf_lookups > 7 ? 't-warn' : 't-good'}>{r.email.spf_lookups} / 10{r.email.spf_all ? ` · ${r.email.spf_all}` : ''}</dd>{/if}
              <dt>DMARC</dt><dd class={r.email.dmarc_policy === 'reject' ? 't-good' : r.email.dmarc_policy === 'quarantine' ? 't-warn' : r.email.dmarc ? 't-warn' : 't-bad'}>{r.email.dmarc_policy ? `p=${r.email.dmarc_policy}${r.email.dmarc_pct != null && r.email.dmarc_pct < 100 ? ` · ${r.email.dmarc_pct}%` : ''}` : '— none —'}</dd>
              <dt>DKIM</dt><dd>{r.email.dkim_selectors.join(', ') || 'no common selector found'}</dd>
            </dl>
            {#each r.email.notes as n}<div class="t-warn" style="padding:4px 16px;font-size:12px">{n}</div>{/each}
          </section>
        {/if}

        {#if r.api_spec.length || r.tools.includes('apispec')}
          <section class="pane" style="border-bottom:1px solid var(--line)" aria-labelledby="api">
            <div class="ph"><h2 id="api">API surface</h2><span class="hint">{r.api_spec.length} exposed</span></div>
            {#if r.api_spec.length}
              <table class="tbl" style="font-size:12px"><tbody>
                {#each r.api_spec as h (h.path)}<tr><td class="mono">{h.path}</td><td class="nw t-mute">{h.status}</td><td class="t-dim">{h.kind}</td></tr>{/each}
              </tbody></table>
            {:else}<div class="empty" style="padding:16px">No OpenAPI/Swagger document or GraphQL endpoint was reachable.</div>{/if}
          </section>
        {/if}

        {#if r.takeover}
          <section class="pane" style="border-right:1px solid var(--line);border-bottom:1px solid var(--line)" aria-labelledby="tk">
            <div class="ph"><h2 id="tk">Subdomain takeover</h2><span class="hint {r.takeover.vulnerable ? 't-bad' : 't-good'}">{r.takeover.vulnerable ? 'at risk' : 'clear'}</span></div>
            <dl class="kv" style="padding:10px 16px">
              <dt>CNAME</dt><dd class="mono" style="overflow-wrap:anywhere">{r.takeover.cname.join(' → ') || 'none'}</dd>
              <dt>Provider</dt><dd>{r.takeover.provider ?? 'not a known takeover-prone provider'}</dd>
            </dl>
            <div class="t-dim" style="padding:0 16px 10px;font-size:12px">{r.takeover.note}</div>
          </section>
        {/if}

        {#if r.js}
          <section class="pane" style="border-bottom:1px solid var(--line)" aria-labelledby="js">
            <div class="ph"><h2 id="js">JavaScript</h2><span class="hint">{r.js.scripts_analysed} script(s) analysed</span></div>
            <div class="sect" style="border-bottom:0">
              <span class="lbl">Libraries detected</span>
              <div style="display:flex;flex-wrap:wrap;gap:6px">{#each r.js.libraries as l (l)}<span class="tag mono">{l}</span>{:else}<span class="t-mute">none detected</span>{/each}</div>
              {#if r.js.secret_hits.length}<span class="lbl" style="margin-top:8px">Secrets (reported, values redacted)</span><div style="display:flex;flex-wrap:wrap;gap:6px">{#each r.js.secret_hits as s (s)}<span class="tag warn mono">{s}</span>{/each}</div>{/if}
              <span class="lbl" style="margin-top:8px">Endpoints referenced · {r.js.endpoints.length}</span>
              <div class="mono t-dim" style="font-size:12px;line-height:1.7;overflow-wrap:anywhere">{r.js.endpoints.join('  ') || 'none'}</div>
            </div>
          </section>
        {/if}

        {#if r.cors}
          <section class="pane" style="border-right:1px solid var(--line);border-bottom:1px solid var(--line)" aria-labelledby="cors">
            <div class="ph"><h2 id="cors">CORS probe</h2><span class="hint">{r.cors.rows.filter((x) => x.verdict === 'reflected').length} of {r.cors.rows.length} origins accepted</span></div>
            <table class="tbl" style="font-size:12px"><thead><tr><th>Path</th><th>Origin tried</th><th>Server says</th><th>Creds</th></tr></thead><tbody>
              {#each r.cors.rows as c, i (i)}<tr><td class="mono">{c.path}</td><td class="mono ell" title={c.origin}>{c.kind}</td><td class={verdictCls(c.verdict)}>{c.verdict}</td><td class={c.credentials ? 't-bad' : 't-mute'}>{c.credentials ? 'allowed' : '–'}</td></tr>{/each}
            </tbody></table>
            {#each r.cors.errors as e}<div class="t-warn" style="padding:4px 16px;font-size:12px">{e}</div>{/each}
          </section>
        {/if}

        {#if r.favicon}
          <section class="pane" style="border-bottom:1px solid var(--line)" aria-labelledby="fav">
            <div class="ph"><h2 id="fav">Favicon</h2><span class="hint">{r.favicon.found ? `${r.favicon.bytes} bytes` : 'none'}</span></div>
            {#if r.favicon.found}
              <dl class="kv" style="padding:10px 16px">
                <dt>URL</dt><dd class="mono" style="overflow-wrap:anywhere">{r.favicon.url}</dd>
                <dt>mmh3</dt><dd class="mono">{r.favicon.mmh3}</dd>
                <dt>Search</dt><dd class="mono t-acc">{r.favicon.shodan_query}</dd>
                <dt>SHA-256</dt><dd class="mono" style="font-size:11px;overflow-wrap:anywhere">{r.favicon.sha256}</dd>
              </dl>
              <div class="t-mute" style="padding:0 16px 10px;font-size:11.5px">Paste the search into Shodan or FOFA to find other hosts serving the same icon: forgotten copies of your site, or the product behind a login.</div>
            {:else}<div class="empty" style="padding:16px">{r.favicon.note ?? 'No icon found.'}</div>{/if}
          </section>
        {/if}
      </div>
    {/if}
  </div>
</div>
