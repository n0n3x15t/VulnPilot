<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { when } from '../lib/format';
  import type { CrawlOutcome, PackagesView, TargetRow } from '../lib/types';
  import Sev from '../components/Sev.svelte';

  let view = $state<PackagesView | null>(null);
  let error = $state<string | null>(null);
  let folder = $state('');
  let busy = $state(false);
  let selected = $state<string | null>(null);
  let show = $state({ vulnerable: true, outdated: true });
  let eco = $state<string | null>(null);
  let q = $state('');

  // crawl a website and audit the packages it ships
  let targets = $state<TargetRow[]>([]);
  let crawlHost = $state('');
  let maxPages = $state(60);
  let crawling = $state(false);
  let crawl = $state<CrawlOutcome | null>(null);
  $effect(() => { app.version; api.targets().then((t) => { targets = t; if (!crawlHost || !t.some((x) => x.host === crawlHost)) crawlHost = (app.reconSite && t.some((x) => x.host === app.reconSite) ? app.reconSite : t[0]?.host) ?? ''; }).catch(() => {}); });
  async function runCrawl() {
    crawling = true; crawl = null;
    try { crawl = await api.runCrawl(crawlHost, maxPages); app.version++; }
    catch (e) { app.say(String(e)); }
    finally { crawling = false; }
  }

  $effect(() => {
    app.version;
    api.packages().then((v) => {
      view = v; error = null;
      if (!selected || !v.projects.some((p) => p.project === selected)) selected = v.projects[0]?.project ?? null;
    }).catch((e) => (error = String(e)));
  });

  const proj = $derived(view?.projects.find((p) => p.project === selected) ?? null);
  const ecos = $derived([...new Set(proj?.rows.map((r) => r.ecosystem) ?? [])]);
  const rows = $derived((proj?.rows ?? []).filter((r) => (r.status === 'vulnerable' ? show.vulnerable : show.outdated) && (!eco || r.ecosystem === eco) && (!q.trim() || `${r.name} ${r.advisories.join(' ')}`.toLowerCase().includes(q.trim().toLowerCase())))
    .sort((a, b) => Number(b.kev) - Number(a.kev) || Number(b.status === 'vulnerable') - Number(a.status === 'vulnerable') || a.name.localeCompare(b.name)));

  async function sbom() {
    busy = true;
    try { app.say(await api.sbomExport(folder.trim())); } catch (e) { app.say(String(e)); } finally { busy = false; }
  }
  async function audit() {
    busy = true;
    try { app.say(await api.runAudit(folder.split(',').map((s) => s.trim()).filter(Boolean))); folder = ''; app.version++; }
    catch (e) { app.say(String(e)); }
    finally { busy = false; }
  }
</script>

<div class="fill">
  <div class="top">
    <h1>packages<span class="dim">· {proj ? `${proj.project} · ${proj.rows.length} flagged · audited ${when(view?.last_audit_at)}` : 'no project audited yet'}</span></h1>
    <div class="right">
      <label class="field" style="width:230px"><input type="text" placeholder="/path/to/project" bind:value={folder} aria-label="Project folder to audit" /></label>
      <button class="btn" onclick={sbom} disabled={busy || !folder.trim()} title="Write a CycloneDX 1.5 SBOM for this folder from its lockfiles. Offline; attaches vulnerabilities from the latest audit.">⇩ sbom</button>
      <button class="btn primary" onclick={audit} disabled={busy || !folder.trim()}>{busy ? 'auditing…' : '+ audit'}</button>
    </div>
  </div>
  {#if error}<div class="empty err">✖ {error}</div>{/if}

  <div class="fbar" role="group" aria-label="Crawl a website">
    <span class="lbl" style="font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--mute)">crawl site</span>
    <select class="field sitepick" bind:value={crawlHost} aria-label="Website to crawl">
      {#each targets as t (t.host)}<option value={t.host}>{t.host}</option>{/each}
    </select>
    <label class="chip" title="Most files to download. Text only (html, js, css, json, source maps); GET only; never leaves this host."><input type="number" min="1" max="500" bind:value={maxPages} style="width:54px;margin:0" aria-label="Maximum files" /> files max</label>
    <button class="btn primary" onclick={runCrawl} disabled={crawling || !crawlHost}>{crawling ? 'crawling…' : '▶ crawl + audit'}</button>
    <span class="t-mute" style="font-size:13px">Downloads this in-scope site's text files, then checks the packages it ships. Never leaves the host; package names go to OSV.</span>
  </div>
  {#if crawl}
    {@const r = crawl.report}
    <div style="padding:10px 18px;border-bottom:1px solid var(--line);font-size:13.5px;display:flex;flex-direction:column;gap:5px">
      <div><b>{r.host}</b> · {r.pages.length} files · {Math.round(r.total_bytes / 1024)} KB · {r.packages.length} package{r.packages.length === 1 ? '' : 's'} found
        {#if crawl.audit_scan_id}· <span class={crawl.vulnerable ? 't-bad' : 't-good'}>{crawl.vulnerable} vulnerable{crawl.kev ? `, ${crawl.kev} exploited` : ''}</span> · saved as project <b>{r.host} (web)</b>{/if}</div>
      {#if r.mirror_dir}<div class="t-mute">mirror: {r.mirror_dir}</div>{/if}
      {#each r.packages as c (c.ecosystem + c.name + c.version)}
        <div class="line" style="padding:2px 0"><span class="id" style="min-width:170px">{c.name}</span><span style="min-width:90px">{c.version}</span><span class="t-dim">{c.how}</span><span class="at t-mute">{c.source}</span></div>
      {/each}
      {#if r.unversioned.length}<div class="t-mute">bundled without a version ({r.unversioned.length}): {r.unversioned.slice(0, 12).join(', ')}</div>{/if}
      {#each r.findings as f, i (i)}<div><Sev sev={f.severity} /> <b>{f.title}</b> <span class="t-mute">{f.endpoint}</span></div>{/each}
      {#if r.external_hosts.length}<div class="t-mute">other hosts linked, never fetched: {r.external_hosts.join(', ')}</div>{/if}
      {#each [...r.notes, ...crawl.audit_notes] as n, i (i)}<div class="t-mute">note: {n}</div>{/each}
    </div>
  {/if}

  {#if proj}
    <div class="stats">
      <div class="stat"><div class="k">Vulnerable</div><div class="v chg">{proj.vulnerable}</div></div>
      <div class="stat"><div class="k">Exploited</div><div class="v t-bad">{proj.kev}</div></div>
      <div class="stat"><div class="k">Outdated</div><div class="v t-dim">{proj.outdated}</div></div>
      <div class="stat"><div class="k">Ecosystems</div><div class="v" style="font-size:14.5px">{ecos.join(' · ') || '–'}</div></div>
    </div>

    <div class="fbar" role="group" aria-label="Filters">
      <select class="field sitepick" bind:value={selected} aria-label="Project">
        {#each view?.projects ?? [] as p (p.project)}<option value={p.project}>{p.project} · {p.kev ? `${p.kev} exploited` : p.vulnerable ? `${p.vulnerable} vuln` : 'clean'}</option>{/each}
      </select>
      <span class="sep"></span>
      <button class="chip" class:on={show.vulnerable} aria-pressed={show.vulnerable} onclick={() => (show = { ...show, vulnerable: !show.vulnerable })}>vulnerable <b>{proj.vulnerable}</b></button>
      <button class="chip" class:on={show.outdated} aria-pressed={show.outdated} onclick={() => (show = { ...show, outdated: !show.outdated })}>outdated <b>{proj.outdated}</b></button>
      <span class="sep"></span>
      <button class="chip" class:on={!eco} onclick={() => (eco = null)}>all</button>
      {#each ecos as e (e)}<button class="chip" class:on={eco === e} onclick={() => (eco = e)}>{e}</button>{/each}
      <span class="grow"></span>
      <label class="field" style="width:200px"><input type="text" bind:value={q} placeholder="package or advisory" aria-label="Search packages" /></label>
      <span class="t-mute" style="font-size:13px">{rows.length}/{proj.rows.length}</span>
    </div>

    <div class="scroll tblzone">
      <table class="tbl fixed">
        <colgroup><col style="width:70px" /><col /><col style="width:100px" /><col style="width:110px" /><col style="width:130px" /><col style="width:110px" /><col style="width:22%" /><col style="width:16%" /></colgroup>
        <thead><tr><th>sev</th><th>package</th><th>eco</th><th>installed</th><th>vulnerable</th><th>upgrade to</th><th>advisories</th><th>file</th></tr></thead>
        <tbody>
          {#each rows as r (r.ecosystem + r.name + r.installed + r.status)}
            <tr class:hot={r.kev}>
              <td>{#if r.status === 'outdated'}<span class="sev old">OLD</span>{:else}<Sev sev={r.severity} kev={r.kev} />{/if}</td>
              <td class="k ell" title="first seen {r.age_days}d ago">{r.name}</td>
              <td class="t-dim nw">{r.ecosystem}</td>
              <td class="ell">{r.installed}{r.exact ? '' : ' (range)'}</td>
              <td class="ell t-dim" title={r.vulnerable_range ?? ''}>{r.vulnerable_range ?? '–'}</td>
              <td class="ell t-good">{r.upgrade_to ?? '–'}</td>
              <td class="ell" title={r.advisories.join(', ')}>{r.advisories.join(', ') || '–'}</td>
              <td class="ell t-mute" title={r.source_file}>{r.source_file}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !rows.length}<div class="empty">Nothing to show with these filters.</div>{/if}
    </div>
  {:else if view}
    <div class="empty" style="padding:32px 16px">No project audited yet. Enter a folder above and press <b>+ audit</b>. Reads lockfiles only; sends package names and versions to OSV, nothing else.</div>
  {/if}
</div>
