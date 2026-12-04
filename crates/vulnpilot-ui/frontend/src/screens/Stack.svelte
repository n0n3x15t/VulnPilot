<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { when } from '../lib/format';
  import type { StackChangeRecord, StackReport, StackTech, StackView, TargetRow } from '../lib/types';
  import Sev from '../components/Sev.svelte';
  import ScopeBar from '../components/ScopeBar.svelte';

  type Row = { host: string; t: StackTech; key: string };
  type Mode = 'tech' | 'fleet' | 'changes';

  let view = $state<StackView>({ sites: [], changes: [] });
  let targets = $state<TargetRow[]>([]);
  let mode = $state<Mode>('tech');
  let cat = $state<'all' | 'action' | 'third' | 'inferred'>('all');
  let drift = $state(true);
  let q = $state('');
  let sel = $state<string | null>(null);
  let busy = $state<string | null>(null);
  let error = $state<string | null>(null);

  const load = () => api.stackLatest().then((v) => (view = v)).catch((e) => (error = String(e)));
  $effect(() => { app.version; load(); api.targets().then((t) => (targets = t)).catch(() => {}); });

  const scoped = $derived(app.site === 'all' || app.site.startsWith('deps:') ? null : app.site);
  const sites = $derived(view.sites.filter((s) => !scoped || s.host === scoped));
  const needs = (t: StackTech) => !!t.eol || t.cves.length > 0 || !!t.newer_branch;
  const all: Row[] = $derived(sites.flatMap((s) => s.techs.map((t) => ({ host: s.host, t, key: `${s.host}|${t.name}` }))));
  const rows = $derived(all.filter((r) => {
    if (cat === 'action' && !needs(r.t)) return false;
    if (cat === 'third' && !r.t.third_party) return false;
    if (cat === 'inferred' && !r.t.inferred) return false;
    const n = q.trim().toLowerCase();
    return !n || `${r.t.name} ${r.t.version ?? ''} ${r.t.category}`.toLowerCase().includes(n);
  }));
  const groups = $derived.by(() => {
    const by = new Map<string, Row[]>();
    for (const r of rows) { const k = scoped ? r.t.category : r.host; if (!by.has(k)) by.set(k, []); by.get(k)!.push(r); }
    return [...by.entries()].map(([head, rs]) => ({ head, rows: rs }));
  });
  $effect(() => {
    if (rows.length && !rows.some((r) => r.key === sel)) sel = rows[0].key;
    if (!rows.length) sel = null;
  });
  const cur = $derived(rows.find((r) => r.key === sel) ?? null);

  const stats = $derived({
    total: all.length,
    cves: all.reduce((n, r) => n + r.t.cves.length, 0),
    eol: all.filter((r) => r.t.eol).length,
    old: all.filter((r) => r.t.newer_branch).length,
    third: all.filter((r) => r.t.third_party).length,
    inferred: all.filter((r) => r.t.inferred).length,
  });

  // fleet matrix: technology x site
  const names = $derived.by(() => {
    const m = new Map<string, { cat: string; versions: Set<string>; bad: boolean }>();
    for (const s of view.sites) for (const t of s.techs) {
      const e = m.get(t.name) ?? { cat: t.category, versions: new Set<string>(), bad: false };
      e.versions.add(t.version ?? ''); e.bad ||= needs(t); m.set(t.name, e);
    }
    return [...m.entries()].filter(([, e]) => !drift || e.versions.size > 1 || e.bad).sort((a, b) => Number(b[1].bad) - Number(a[1].bad) || a[0].localeCompare(b[0]));
  });
  const cellOf = (s: StackReport, name: string) => s.techs.find((t) => t.name === name);
  const cellCls = (t: StackTech | undefined) => (!t ? 'none' : t.cves.some((c) => c.kev) ? 'kev' : t.eol || t.cves.length ? 'bad' : t.newer_branch ? 'old' : 'ok');
  const cellText = (t: StackTech | undefined) => (!t ? '–' : `${t.version ?? 'detected'}${t.cves.some((c) => c.kev) ? ' · KEV' : t.eol ? ' · EOL' : t.cves.length ? ` · ${t.cves.length} CVE` : ''}`);

  const changes = $derived(view.changes.filter((c: StackChangeRecord) => !scoped || c.host === scoped));
  const GLYPH: Record<string, [string, string]> = { appeared: ['+', 't-acc'], removed: ['−', 't-mute'], version: ['↑', 't-good'], downgrade: ['↓', 't-bad'], hidden: ['?', 't-info'] };

  const confColor = (c: number) => (c >= 90 ? 'var(--good)' : c >= 75 ? 'var(--warn)' : 'var(--info)');
  function parts(detail: string, matched: string): [string, string, string] {
    const i = matched ? detail.indexOf(matched) : -1;
    return i < 0 ? [detail, '', ''] : [detail.slice(0, i), matched, detail.slice(i + matched.length)];
  }

  async function detect() {
    const hosts = scoped ? [scoped] : targets.map((t) => t.host);
    error = null;
    for (const h of hosts) {
      busy = h;
      try { await api.runRecon(h, ['stack']); } catch (e) { error = `${h}: ${e instanceof Error ? e.message : String(e)}`; }
    }
    busy = null;
    await load();
  }
  const exportSbom = () => api.stackSbomExport().then((m) => app.say(m)).catch((e) => app.say(String(e)));
  const seen = $derived(sites.length ? sites.map((s) => s.at).sort().at(-1) ?? '' : '');
</script>

<div class="fill">
  <div class="top">
    <h1>stack<span class="dim">· {scoped ?? 'all sites'} · {stats.total} technologies{seen ? ` · detected ${when(seen)}` : ''}</span></h1>
    <div class="right">
      <div class="seg" role="group" aria-label="View">
        <button class:on={mode === 'tech'} onclick={() => (mode = 'tech')}>technologies</button>
        <button class:on={mode === 'fleet'} onclick={() => (mode = 'fleet')}>all sites</button>
        <button class:on={mode === 'changes'} onclick={() => (mode = 'changes')}>changes{changes.length ? ` · ${changes.length}` : ''}</button>
      </div>
      <button class="btn" onclick={exportSbom} title="CycloneDX with the detected web components">⇩ sbom</button>
      <button class="btn primary" onclick={detect} disabled={!!busy || !targets.length}>{busy ? `detecting ${busy}…` : `▶ detect${scoped ? '' : ' all'}`}</button>
    </div>
  </div>

  <ScopeBar />

  <div class="stats">
    <div class="stat"><div class="k">technologies</div><div class="v">{stats.total}</div><div class="s">{new Set(all.map((r) => r.t.category)).size} categories</div></div>
    <div class="stat"><div class="k">known CVEs</div><div class="v" class:t-bad={stats.cves}>{stats.cves}</div><div class="s">for the detected versions</div></div>
    <div class="stat"><div class="k">end of life</div><div class="v" class:t-bad={stats.eol}>{stats.eol}</div><div class="s">no security fixes</div></div>
    <div class="stat"><div class="k">outdated</div><div class="v" class:t-warn={stats.old}>{stats.old}</div><div class="s">newer branch exists</div></div>
    <div class="stat"><div class="k">third parties</div><div class="v">{stats.third}</div><div class="s">scripts from other origins</div></div>
    <div class="stat"><div class="k">inferred</div><div class="v" class:t-info={stats.inferred}>{stats.inferred}</div><div class="s">implied, not announced</div></div>
  </div>
  {#if error}<div class="empty err">✖ {error}</div>{/if}

  {#if mode === 'tech'}
    <div class="fbar" role="group" aria-label="Filters">
      {#each [['all', 'all'], ['action', 'needs action'], ['third', 'third party'], ['inferred', 'inferred']] as [id, label] (id)}
        <button class="chip" class:on={cat === id} aria-pressed={cat === id} onclick={() => (cat = id as typeof cat)}>{label}</button>
      {/each}
      <span class="grow"></span>
      <label class="field" style="width:220px"><input type="text" placeholder="filter by name or version" bind:value={q} aria-label="Filter technologies" /></label>
      <span class="t-mute" style="font-size:13px">{rows.length}/{all.length}</span>
    </div>
    <div class="scroll tblzone">
      <table class="tbl fixed">
        <colgroup><col style="width:190px" /><col style="width:100px" /><col style="width:118px" /><col style="width:300px" /><col /><col style="width:150px" /></colgroup>
        <thead><tr><th>technology</th><th>version</th><th>confidence</th><th>status</th><th>seen in</th><th>{scoped ? 'category' : 'site'}</th></tr></thead>
        <tbody>
          {#each groups as g (g.head)}
            <tr class="grp"><td colspan="6">{g.head}<span class="n">{g.rows.length}</span></td></tr>
            {#each g.rows as r (r.key)}
              <tr data-key={r.key} class:sel={r.key === sel} onclick={() => (sel = r.key)}>
                <td class="tn">{r.t.name}</td>
                <td>{r.t.version ?? '–'}</td>
                <td><span class="conf"><i style="--w:{r.t.confidence}%;--c:{confColor(r.t.confidence)}"></i>{r.t.confidence}%</span></td>
                <td>
                  {#if r.t.eol}<span class="tag bad">END OF LIFE</span>{/if}
                  {#if r.t.cves.length}<span class="tag bad">{r.t.cves.length} CVE</span>{/if}
                  {#if r.t.newer_branch}<span class="tag warn">NEWER {r.t.newer_branch}</span>{/if}
                  {#if r.t.inferred}<span class="tag">INFERRED</span>{/if}
                  {#if r.t.third_party}<span class="tag">3RD PARTY</span>{/if}
                </td>
                <td class="ell t-dim" title={r.t.evidence[0]?.detail}>{r.t.evidence[0]?.source ?? ''}{r.t.evidence.length > 1 ? ` · +${r.t.evidence.length - 1}` : ''}</td>
                <td class="ell t-mute">{scoped ? r.t.category : r.host}</td>
              </tr>
            {/each}
          {/each}
        </tbody>
      </table>
      {#if !rows.length}<div class="empty">{view.sites.length ? 'Nothing matches these filters.' : 'No stack yet. Press detect: it reads one home-page response and the site’s own DNS, nothing else.'}</div>{/if}
    </div>
    <div class="dock" aria-live="polite">
      {#if !cur}<div class="empty">Select a technology to see the proof for it.</div>{:else}
        {@const t = cur.t}
        <div class="dcol">
          <span class="lbl">detected</span>
          <h3 style="margin:0">{t.name} {t.version ?? ''}</h3>
          <div class="t-dim">{t.category} · {cur.host}</div>
          <div class="t-dim">confidence {t.confidence}% · {t.evidence.length} signal{t.evidence.length === 1 ? '' : 's'}{t.inferred ? ' · inferred only' : ''}</div>
          {#if t.eol}<div class="t-bad">End of life since {t.eol}: this branch gets no security fixes.</div>{/if}
          {#if t.newer_branch}<div class="t-warn">A newer branch exists ({t.newer_branch}).</div>{/if}
          {#if !t.eol && !t.newer_branch}<div class="t-mute">No lifecycle problem known for this version.</div>{/if}
        </div>
        <div class="dcol">
          <span class="lbl">proof</span>
          {#each t.evidence as p, i (i)}
            {@const [a, m, z] = parts(p.detail, p.matched)}
            <div class="ev"><span class="src">{p.source} · {p.confidence}%</span><code>{a}{#if m}<mark>{m}</mark>{/if}{z}</code></div>
          {/each}
        </div>
        <div class="dcol">
          <span class="lbl">known vulnerabilities</span>
          {#each t.cves as c (c.id)}
            <div class="line"><Sev sev={c.severity} /><span class="id">{c.id}</span>{#if c.kev}<span class="tag bad">KEV</span>{/if}<span class="at" title={c.summary}>{c.summary}</span></div>
          {/each}
          {#if !t.cves.length}<div class="t-good">✓ none in the local threat data for this version</div><div class="t-mute">Absence of a record is not proof it is safe. Sync the KEV feed for wider coverage.</div>{/if}
        </div>
      {/if}
    </div>
  {:else if mode === 'fleet'}
    <div class="fbar">
      <button class="chip" class:on={drift} aria-pressed={drift} onclick={() => (drift = !drift)}>drift or needs action only</button>
      <span class="t-mute" style="font-size:13px">{names.length} technologies across {view.sites.length} sites</span>
    </div>
    <div class="scroll tblzone">
      <table class="tbl">
        <thead><tr><th>technology</th>{#each view.sites as s (s.host)}<th>{s.host}</th>{/each}</tr></thead>
        <tbody>
          {#each names as [name, e] (name)}
            <tr><td class="k">{name} <span class="t-mute">{e.cat}</span></td>
              {#each view.sites as s (s.host)}{@const t = cellOf(s, name)}<td><span class="cell {cellCls(t)}">{cellText(t)}</span></td>{/each}
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !names.length}<div class="empty">{view.sites.length ? 'No drift: every site runs the same versions and nothing needs action.' : 'No stack yet. Press detect.'}</div>{/if}
    </div>
  {:else}
    <div class="scroll tblzone">
      {#each changes as c, i (i)}
        <div class="line" style="padding:7px 18px">
          <span class="ts">{when(c.at)}</span>
          <span class={GLYPH[c.kind]?.[1] ?? ''} style="width:14px;font-weight:700">{GLYPH[c.kind]?.[0] ?? '·'}</span>
          <span class="id" style="min-width:150px">{c.name}</span>
          <span class="t-mute" style="min-width:150px">{c.host}</span>
          <span class="at">{c.kind}{c.from || c.to ? ` · ${c.from ?? '–'} → ${c.to ?? '–'}` : ''} · {c.detail}</span>
        </div>
      {/each}
      {#if !changes.length}<div class="empty">No changes yet. Each detection is compared with the previous one for the same site.</div>{/if}
    </div>
  {/if}
</div>
