<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { when } from '../lib/format';
  import type { StackBranch, StackChangeRecord, StackReport, StackTech, StackView, TargetRow } from '../lib/types';
  import Sev from '../components/Sev.svelte';
  import ScopeBar from '../components/ScopeBar.svelte';

  type Row = { host: string; t: StackTech; key: string };
  type Mode = 'tech' | 'fleet' | 'changes';

  let view = $state<StackView>({ sites: [], changes: [] });
  let targets = $state<TargetRow[]>([]);
  let mode = $state<Mode>('tech');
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
    const n = q.trim().toLowerCase();
    return !n || `${r.t.name} ${r.t.version ?? ''} ${r.t.category}`.toLowerCase().includes(n);
  }));
  // list buckets, worst first; keys stay stable so the selection survives a refresh
  type Bucket = 'action' | 'outdated' | 'ok';
  const bucketOf = (t: StackTech): Bucket => (t.eol || t.cves.length ? 'action' : t.newer_branch ? 'outdated' : 'ok');
  const BUCKETS: [Bucket, string][] = [['action', 'Needs action'], ['outdated', 'Outdated'], ['ok', 'No known issues']];
  const groups = $derived(BUCKETS.map(([id, head]) => ({ id, head, rows: rows.filter((r) => bucketOf(r.t) === id) })).filter((g) => g.rows.length));
  const flat = $derived(groups.flatMap((g) => g.rows));
  $effect(() => {
    if (flat.length && !flat.some((r) => r.key === sel)) sel = flat[0].key;
    if (!flat.length) sel = null;
  });
  const cur = $derived(flat.find((r) => r.key === sel) ?? null);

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

  const dotOf = (t: StackTech) => (t.cves.some((c) => c.kev) || t.eol || t.cves.length ? 'bad' : t.newer_branch ? 'old' : t.third_party ? 'n' : 'ok');
  const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const ms = (d: string) => new Date(`${d.slice(0, 10)}T00:00:00Z`).getTime();
  const mon = (d: string | number) => { const x = new Date(typeof d === 'number' ? d : ms(d)); return `${MON[x.getUTCMonth()]} ${x.getUTCFullYear()}`; };
  const NOW = Date.now();
  const sayAge = (d: string) => {
    const days = Math.round(Math.abs(NOW - ms(d)) / 86_400_000);
    const y = Math.floor(days / 365), m = Math.floor((days % 365) / 30);
    return y >= 1 ? `${y} year${y === 1 ? '' : 's'}${m ? ` ${m} mo` : ''}` : m >= 1 ? `${m} month${m === 1 ? '' : 's'}` : `${days} day${days === 1 ? '' : 's'}`;
  };
  // Support timeline geometry: released -> end of fixes -> today, on one scale. Percent positions, no libraries.
  function line(t: StackTech) {
    const l = t.lifecycle;
    if (!l?.released) return null;
    const a = ms(l.released), e = l.eol ? ms(l.eol) : null;
    const end = Math.max(NOW, e ?? 0) * 1 + (Math.max(NOW, e ?? 0) - a) * 0.05;
    const p = (x: number) => Math.min(100, Math.max(0, ((x - a) / (end - a)) * 100));
    const pe = e == null ? null : p(e), pn = p(NOW);
    return { a, e, pe, pn, ended: e != null && e <= NOW };
  }
  const anchor = (pct: number) => (pct > 82 ? 'translateX(-100%)' : pct < 10 ? 'none' : 'translateX(-50%)');
  function rung(b: StackBranch): [string, string] {
    if (b.eol && ms(b.eol) <= NOW) return [`end of life ${mon(b.eol)}`, 'bad'];
    if (b.eol) return [`supported until ${mon(b.eol)}`, 'good'];
    return [b.released ? `released ${mon(b.released)}` : '', b.latest ? 'good' : 'mute'];
  }
  function verdict(t: StackTech): { cls: string; text: string } {
    const bits: string[] = [];
    if (t.eol) bits.push(`End of life since ${mon(t.eol)} (${sayAge(t.eol)} ago): this branch gets no security fixes.`);
    if (t.cves.length) bits.push(`${t.cves.length} known CVE${t.cves.length === 1 ? '' : 's'} apply to this version${t.cves.some((c) => c.kev) ? ', and at least one is being exploited' : ''}.`);
    if (t.newer_branch) bits.push(`A newer branch exists (${t.newer_branch}).`);
    if (bits.length) return { cls: t.eol || t.cves.length ? 't-bad' : 't-warn', text: bits.join(' ') };
    const until = t.lifecycle?.eol;
    return { cls: 't-good', text: until ? `Supported until ${mon(until)}. No known problem for this version.` : t.version ? 'No lifecycle problem known for this version.' : 'No version is announced, so there is nothing to check against a lifecycle.' };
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
    <h1>stack<span class="dim">· {scoped ?? 'all sites'} · {stats.total} technologies{stats.eol ? ` · ${stats.eol} end of life` : ''}{stats.cves ? ` · ${stats.cves} CVE` : ''}{seen ? ` · detected ${when(seen)}` : ''}</span></h1>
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

  {#if mode !== 'tech'}<div class="stats">
    <div class="stat"><div class="k">technologies</div><div class="v">{stats.total}</div><div class="s">{new Set(all.map((r) => r.t.category)).size} categories</div></div>
    <div class="stat"><div class="k">known CVEs</div><div class="v" class:t-bad={stats.cves}>{stats.cves}</div><div class="s">for the detected versions</div></div>
    <div class="stat"><div class="k">end of life</div><div class="v" class:t-bad={stats.eol}>{stats.eol}</div><div class="s">no security fixes</div></div>
    <div class="stat"><div class="k">outdated</div><div class="v" class:t-warn={stats.old}>{stats.old}</div><div class="s">newer branch exists</div></div>
    <div class="stat"><div class="k">third parties</div><div class="v">{stats.third}</div><div class="s">scripts from other origins</div></div>
    <div class="stat"><div class="k">inferred</div><div class="v" class:t-info={stats.inferred}>{stats.inferred}</div><div class="s">implied, not announced</div></div>
  </div>{/if}
  {#if error}<div class="empty err">✖ {error}</div>{/if}

  {#if mode === 'tech'}
    <div class="sk">
      <nav class="sk-list" aria-label="Technologies">
        <div class="sk-find"><label class="field"><input type="text" placeholder="filter by name or version" bind:value={q} aria-label="Filter technologies" /></label></div>
        <div class="sk-scroll">
          {#each groups as g (g.id)}
            <div class="sk-grp"><span>{g.head}</span><b>{g.rows.length}</b></div>
            {#each g.rows as r (r.key)}
              <button class="sk-li" class:on={r.key === sel} data-key={r.key} aria-pressed={r.key === sel} onclick={() => (sel = r.key)}>
                <i class="dot {dotOf(r.t)}"></i>
                <span class="nm">{r.t.name}{#if !scoped}<small>{r.host}</small>{/if}</span>
                <span class="vr">{r.t.version ?? ''}</span>
              </button>
            {/each}
          {/each}
          {#if !flat.length}<div class="empty">{view.sites.length ? 'Nothing matches the filter.' : 'No stack yet. Press detect: it reads one home-page response and the site’s own DNS, nothing else.'}</div>{/if}
        </div>
      </nav>

      <section class="sk-detail" aria-live="polite">
        {#if !cur}<div class="empty">Select a technology to see its lifecycle and proof.</div>{:else}
          {@const t = cur.t}
          {@const v = verdict(t)}
          {@const tl = line(t)}
          <header class="sk-head">
            <h2>{t.name}</h2>
            {#if t.version}<span class="sk-ver">{t.version}</span>{/if}
            <span class="sk-meta">{t.category}{#if !scoped} · {cur.host}{/if} · confidence {t.confidence}%{t.inferred ? ' · inferred only' : ''}{t.third_party ? ' · third party' : ''}</span>
          </header>
          <p class="sk-verdict {v.cls}">{v.text}</p>

          {#if tl}
            <div class="sk-tl">
              <span class="lbl">support timeline</span>
              <div class="sk-track">
                {#if tl.pe != null}
                  <i class="ok" style="left:0;width:{Math.min(tl.pe, tl.pn)}%"></i>
                  {#if tl.ended}<i class="no" style="left:{tl.pe}%;width:{Math.max(0, tl.pn - tl.pe)}%"></i>{:else}<i class="ok" style="left:{tl.pn}%;width:{Math.max(0, tl.pe - tl.pn)}%;opacity:.45"></i>{/if}
                  <b class="mk" style="left:{tl.pe}%"><span class="below" style="transform:{anchor(tl.pe)}"><em>{tl.ended ? 'Fixes stopped' : 'Fixes end'}</em>{mon(t.lifecycle!.eol!)}</span></b>
                {:else}
                  <i class="ok" style="left:0;width:{tl.pn}%"></i>
                {/if}
                <b class="mk now" style="left:{tl.pn}%"><span class="above" style="transform:{anchor(tl.pn)}"><em>Today</em>{mon(NOW)}</span></b>
              </div>
              <div class="sk-ends"><span>Released {mon(t.lifecycle!.released!)}</span></div>
            </div>
          {:else if t.lifecycle?.eol}
            <div class="sk-tl"><span class="lbl">support</span><div class="t-dim">Fixes {ms(t.lifecycle.eol) <= NOW ? 'stopped' : 'end'} {mon(t.lifecycle.eol)}.</div></div>
          {/if}

          {#if t.lifecycle && t.lifecycle.ladder.length > 1}
            <div class="sk-ladder">
              <span class="lbl">versions</span>
              {#each t.lifecycle.ladder as b (b.branch)}
                {@const [txt, cls] = rung(b)}
                <div class="rung" class:you={b.you}><span class="b">{b.branch}</span><span class="who">{b.you ? 'your version' : b.latest ? 'newest known' : ''}</span><span class="t-{cls}">{txt}</span></div>
              {/each}
            </div>
          {/if}

          <div class="sk-two">
            <div>
              <span class="lbl">proof</span>
              {#each t.evidence as p, i (i)}
                {@const [a, m, z] = parts(p.detail, p.matched)}
                <div class="ev"><span class="src">{p.source} · {p.confidence}%</span><code>{a}{#if m}<mark>{m}</mark>{/if}{z}</code></div>
              {/each}
            </div>
            <div>
              <span class="lbl">known vulnerabilities</span>
              {#each t.cves as c (c.id)}
                <div class="line"><Sev sev={c.severity} /><span class="id">{c.id}</span>{#if c.kev}<span class="tag bad">KEV</span>{/if}<span class="at" title={c.summary}>{c.summary}</span></div>
              {/each}
              {#if !t.cves.length}<div class="t-good">✓ none in the local threat data for this version</div><div class="t-mute">Absence of a record is not proof it is safe. Sync the KEV feed for wider coverage.</div>{/if}
            </div>
          </div>
        {/if}
      </section>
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
