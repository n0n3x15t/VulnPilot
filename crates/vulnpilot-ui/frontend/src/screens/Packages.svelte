<script lang="ts">
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { when } from '../lib/format';
  import type { PackagesView } from '../lib/types';
  import Cmd from '../components/Cmd.svelte';
  import Pane from '../components/Pane.svelte';
  import Empty from '../components/Empty.svelte';
  import Sev from '../components/Sev.svelte';

  let view = $state<PackagesView | null>(null);
  let error = $state<string | null>(null);
  let folder = $state('');
  let busy = $state(false);
  let showOutdated = $state(true);

  $effect(() => { app.version; api.packages().then((v) => { view = v; error = null; }).catch((e) => (error = String(e))); });

  async function audit() {
    busy = true;
    try { app.say(await api.runAudit(folder.split(',').map((s) => s.trim()).filter(Boolean))); app.version++; }
    catch (e) { app.say(String(e)); }
    finally { busy = false; }
  }
</script>

<Cmd text="vulnpilot-cli audit ./project" />

<div class="chips">
  <input type="text" placeholder="project folder(s), comma separated" bind:value={folder} style="flex:1 1 320px" aria-label="Project folders to audit" />
  <button class="btn" onclick={audit} disabled={busy || !folder.trim()}>{busy ? 'auditing…' : '▶ audit'}</button>
  <button class="chip" class:on={showOutdated} onclick={() => (showOutdated = !showOutdated)} aria-pressed={showOutdated}>show outdated</button>
  <span class="hint">last audit: {when(view?.last_audit_at)}</span>
</div>
<div class="hint">Reads lockfiles only (never runs your package manager) and asks OSV for advisories. KEV matches are pinned first.</div>

{#if error}<Empty text={error} error />{/if}

{#if view && !view.projects.length}
  <Empty text="no audited projects yet. Enter a folder above." />
{/if}

{#each view?.projects ?? [] as p (p.project)}
  <Pane title="{p.project} · {p.vulnerable} vulnerable · {p.outdated} outdated{p.kev ? ` · ${p.kev} KEV` : ''}" alarm={p.kev > 0}>
    <table class="t">
      <thead><tr><th>SEV</th><th>PACKAGE</th><th>INSTALLED</th><th>UPGRADE TO</th><th>ADVISORIES</th><th>FILE</th></tr></thead>
      <tbody>
        {#each p.rows.filter((r) => showOutdated || r.status === 'vulnerable') as r (r.ecosystem + r.name + r.installed + r.status)}
          <tr>
            <td class="nw">{#if r.status === 'outdated'}<span class="dim sev">OLD</span>{:else}<Sev sev={r.severity} kev={r.kev} />{/if}</td>
            <td>{r.name} <span class="dim">{r.ecosystem}</span></td>
            <td>{r.installed}{r.exact ? '' : ' (range)'}</td>
            <td class="g">{r.upgrade_to ?? '–'}</td>
            <td class="dim">{r.advisories.join(', ') || '–'}</td>
            <td class="dim">{r.source_file}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </Pane>
{/each}
