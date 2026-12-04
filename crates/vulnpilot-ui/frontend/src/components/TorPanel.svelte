<script lang="ts">
  // Tor mode: when on, ALL traffic goes through Tor and nothing is ever sent directly.
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import Dialog from './Dialog.svelte';

  let mode = $state<'embedded' | 'external'>('embedded');
  let socks = $state('127.0.0.1:9050');
  let busy = $state(false);
  let error = $state<string | null>(null);

  $effect(() => {
    api.torSettings().then((s) => { mode = s.mode; if (s.socks) socks = s.socks; }).catch(() => {});
    app.refreshTor();
  });
  const st = $derived(app.tor);
  const on = $derived(!!st?.enabled);

  async function apply(enable: boolean) {
    busy = true; error = null;
    try { app.tor = await api.torSet(enable, mode, mode === 'external' ? socks : null); app.refreshTor(); app.version++; }
    catch (e) { error = String(e); }
    finally { busy = false; }
  }
</script>

<Dialog title="Tor mode" onclose={() => (app.torOpen = false)}>
  <div class="t-dim">When on, <b>all</b> traffic goes through Tor: scans, recon, feed downloads, alerts and DNS lookups. If Tor is not connected, requests are blocked, never sent in the clear.</div>
  <div class="chips" role="radiogroup" aria-label="Tor source">
    <label class="chip" class:on={mode === 'embedded'}><input type="radio" bind:group={mode} value="embedded" disabled={busy || on} /> Built-in Tor</label>
    <label class="chip" class:on={mode === 'external'}><input type="radio" bind:group={mode} value="external" disabled={busy || on} /> My own Tor</label>
  </div>
  {#if mode === 'external'}
    <label style="display:flex;flex-direction:column;gap:6px"><span class="lbl">SOCKS address (this machine only; Tor Browser uses 127.0.0.1:9150)</span>
      <span class="field"><input type="text" bind:value={socks} disabled={busy || on} aria-label="Tor SOCKS address" spellcheck="false" /></span></label>
  {:else}
    <div class="t-mute" style="font-size:13.5px">Runs the Tor protocol inside VulnPilot, nothing to install. The first connection can take up to a minute.</div>
  {/if}
  {#if st && st.state !== 'off'}
    <div class={st.state === 'ready' ? 't-good' : st.state === 'error' ? 't-bad' : 't-warn'}>{st.state === 'ready' ? '✓' : st.state === 'error' ? '✖' : '◐'} {st.message}</div>
    {#if st.state === 'connecting'}<div class="bar"><span style="width:{Math.max(4, st.progress * 100)}%"></span></div>{/if}
    {#if st.socks}<div class="t-mute mono" style="font-size:12.5px">local proxy {st.socks}</div>{/if}
  {/if}
  {#if error}<div class="err" role="alert">✖ {error}</div>{/if}
  <div class="t-mute" style="font-size:13.5px">Tor hides your IP address from the target. Scope, ownership proof, rate limits and the audit log still apply. Local and private addresses cannot be reached over Tor and are skipped. Some sites block Tor.</div>
  {#snippet footer()}
    <button class="btn" onclick={() => (app.torOpen = false)}>Close</button>
    {#if on}<button class="btn danger" onclick={() => apply(false)} disabled={busy}>Turn off</button>
    {:else}<button class="btn primary" onclick={() => apply(true)} disabled={busy}>{busy ? 'Starting…' : 'Turn on'}</button>{/if}
  {/snippet}
</Dialog>
