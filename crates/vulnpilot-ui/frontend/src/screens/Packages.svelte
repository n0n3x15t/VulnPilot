<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { when } from '../lib/format';
  import type { PackagesView } from '../lib/types';
  import Sev from '../components/Sev.svelte';

  let view = $state<PackagesView | null>(null);
  let error = $state<string | null>(null);
  let folder = $state('');
  let busy = $state(false);
  let selected = $state<string | null>(null);
  let show = $state({ vulnerable: true, outdated: true });
  let eco = $state<string | null>(null);
  let q = $state('');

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

  async function audit() {
    busy = true;
    try { app.say(await api.runAudit(folder.split(',').map((s) => s.trim()).filter(Boolean))); folder = ''; app.version++; }
    catch (e) { app.say(String(e)); }
    finally { busy = false; }
  }
</script>

<div class="split" style="flex:1">
  <aside class="pane rail" aria-label="Projects">
    <div class="ph" style="background:var(--panel);min-height:52px"><h2>Projects</h2><span class="hint">{view?.projects.length ?? 0}</span></div>
    <div class="list">
      {#each view?.projects ?? [] as p (p.project)}
        <button class="item" class:on={selected === p.project} onclick={() => (selected = p.project)}>
          <span class="row"><span class="name" style="font-weight:600">{p.project}</span><span style="font-size:11px" class={p.kev ? 't-bad' : p.vulnerable ? 't-acc' : 't-good'}>{p.kev ? `${p.kev} exploited` : p.vulnerable ? `${p.vulnerable} vulnerable` : 'clean'}</span></span>
          <span class="t-mute" style="font-size:11px">{p.rows.length} flagged · {p.outdated} outdated</span>
        </button>
      {/each}
    </div>
    <div class="sect" style="margin-top:auto;border-top:1px solid var(--line);border-bottom:0">
      <span class="lbl">Audit a project</span>
      <span class="field"><input type="text" placeholder="/path/to/project" bind:value={folder} aria-label="Project folder to audit" /></span>
      <button class="btn primary" onclick={audit} disabled={busy || !folder.trim()}>{busy ? 'Auditing…' : 'Audit'}</button>
      <span class="t-mute" style="font-size:11px">Reads lockfiles only. Sends package names and versions to OSV, nothing else.</span>
    </div>
  </aside>

  <div class="pane grow" style="flex:999 1 640px">
    <div class="top">
      <h1>{proj?.project ?? 'Packages'}</h1>
      <span class="meta">{proj ? `${proj.rows.length} flagged packages · audited ${when(view?.last_audit_at)}` : 'no project audited yet'}</span>
      <div class="right"><label class="field" style="width:240px"><input type="text" bind:value={q} placeholder="Package or advisory" aria-label="Search packages" /></label></div>
    </div>
    {#if error}<div class="empty err">✖ {error}</div>{/if}
    {#if proj}
      <div class="stats">
        <div class="stat"><div class="k">Vulnerable</div><div class="v t-acc">{proj.vulnerable}</div></div>
        <div class="stat"><div class="k">Exploited</div><div class="v t-bad">{proj.kev}</div></div>
        <div class="stat"><div class="k">Outdated</div><div class="v t-dim">{proj.outdated}</div></div>
        <div class="stat"><div class="k">Ecosystems</div><div class="v" style="font-size:15px">{ecos.join(' · ') || '–'}</div></div>
      </div>
      <div class="chips" style="padding:10px 16px;border-bottom:1px solid var(--line)">
        <button class="chip" class:on={show.vulnerable} aria-pressed={show.vulnerable} onclick={() => (show = { ...show, vulnerable: !show.vulnerable })}>vulnerable {proj.vulnerable}</button>
        <button class="chip" class:on={show.outdated} aria-pressed={show.outdated} onclick={() => (show = { ...show, outdated: !show.outdated })}>outdated {proj.outdated}</button>
        <span class="t-mute" style="margin:0 4px">|</span>
        <button class="chip" class:on={!eco} onclick={() => (eco = null)}>all ecosystems</button>
        {#each ecos as e (e)}<button class="chip" class:on={eco === e} onclick={() => (eco = e)}>{e}</button>{/each}
      </div>
      <div class="scroll" style="flex:1">
        <table class="tbl">
          <thead><tr><th>Sev</th><th>Package</th><th>Ecosystem</th><th>Installed</th><th>Vulnerable</th><th>Upgrade to</th><th>Advisories</th><th>File</th></tr></thead>
          <tbody>
            {#each rows as r (r.ecosystem + r.name + r.installed + r.status)}
              <tr>
                <td>{#if r.status === 'outdated'}<span class="sev old">OLD</span>{:else}<Sev sev={r.severity} kev={r.kev} />{/if}</td>
                <td style="font-weight:500">{r.name}<span class="sub">first seen {r.age_days}d ago</span></td>
                <td class="t-dim">{r.ecosystem}</td>
                <td class="mono">{r.installed}{r.exact ? '' : ' (range)'}</td>
                <td class="mono t-dim">{r.vulnerable_range ?? '–'}</td>
                <td class="mono t-good">{r.upgrade_to ?? '–'}</td>
                <td class="mono" style="font-size:12px">{r.advisories.join(', ') || '–'}</td>
                <td class="mono t-mute" style="font-size:12px">{r.source_file}</td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if !rows.length}<div class="empty">Nothing to show with these filters.</div>{/if}
      </div>
    {:else if view}
      <div class="empty" style="padding:32px 16px">No project audited yet. Enter a folder on the left and press <b>Audit</b>.</div>
    {/if}
  </div>
</div>
