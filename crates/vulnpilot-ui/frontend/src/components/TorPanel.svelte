<script lang="ts">
  // Tor mode popup. When on, ALL traffic (scans, recon, feeds, alerts, DNS) goes through Tor and nothing is ever
  // sent directly: if Tor is not connected, requests are blocked rather than falling back.
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import type { TorSettings } from '../lib/types';

  let mode = $state<'embedded' | 'external'>('embedded');
  let socks = $state('127.0.0.1:9050');
  let busy = $state(false);
  let error = $state<string | null>(null);

  $effect(() => {
    api.torSettings().then((s: TorSettings) => { mode = s.mode; if (s.socks) socks = s.socks; }).catch(() => {});
    app.refreshTor();
  });

  const st = $derived(app.tor);
  const on = $derived(!!st?.enabled);
  const blocks = $derived(Math.round((st?.progress ?? 0) * 24));

  async function apply(enable: boolean) {
    busy = true; error = null;
    try { app.tor = await api.torSet(enable, mode, mode === 'external' ? socks : null); app.refreshTor(); app.version++; }
    catch (e) { error = String(e); }
    finally { busy = false; }
  }
  function close() { app.torOpen = false; }
  function onKey(e: KeyboardEvent) { if (e.key === 'Escape') { e.preventDefault(); close(); } }
</script>

<svelte:window onkeydown={onKey} />

<div class="scrim" role="presentation" onmousedown={(e) => { if (e.target === e.currentTarget) close(); }}>
  <div class="dialog wide ln" role="dialog" aria-modal="true" aria-labelledby="tor-title">
    <div id="tor-title" class="g" style="font-weight:700;font-size:16px">tor mode</div>
    <div class="hint" style="margin:4px 0 12px">When on, <b>all</b> traffic goes through Tor: scans, recon, feed downloads, alerts and DNS lookups. Nothing is ever sent directly. If Tor is not connected, requests are blocked, not sent in the clear.</div>

    <div class="seg" role="radiogroup" aria-label="Tor source" style="margin-bottom:10px">
      <label class="chip" class:on={mode === 'embedded'} style="cursor:pointer"><input type="radio" bind:group={mode} value="embedded" disabled={busy || on} style="margin:0" /> built-in Tor</label>
      <label class="chip" class:on={mode === 'external'} style="cursor:pointer"><input type="radio" bind:group={mode} value="external" disabled={busy || on} style="margin:0" /> my own Tor</label>
    </div>
    {#if mode === 'external'}
      <label style="display:flex;flex-direction:column;gap:6px;margin-bottom:10px">
        <span class="hint">SOCKS ADDRESS (this machine only; Tor Browser uses 127.0.0.1:9150)</span>
        <input type="text" bind:value={socks} disabled={busy || on} aria-label="Tor SOCKS address" spellcheck="false" />
      </label>
    {:else}
      <div class="hint" style="margin-bottom:10px">Runs the Tor protocol inside VulnPilot: nothing to install. The first connection takes up to a minute.</div>
    {/if}

    {#if st && st.state !== 'off'}
      <div style="margin:6px 0 12px">
        <div class={st.state === 'ready' ? 'g' : st.state === 'error' ? 'err' : 'a'} style="overflow-wrap:anywhere">{st.state === 'ready' ? '✓' : st.state === 'error' ? '✖' : '◐'} {st.message}</div>
        {#if st.state === 'connecting'}<div class="a" style="margin-top:6px"><span class="bar" style="width:{Math.max(4, (blocks / 24) * 100)}%;height:10px;animation:none"></span></div>{/if}
        {#if st.socks}<div class="hint" style="margin-top:4px">local proxy {st.socks}</div>{/if}
      </div>
    {/if}
    {#if error}<div class="err" role="alert" style="overflow-wrap:anywhere">✖ {error}</div>{/if}

    <div class="hint" style="margin-bottom:12px">
      Tor hides your IP address from the target. It does not bypass anything else: the scope, ownership proof, rate limit and audit log still apply. Local and private addresses (localhost, 192.168.x.x) cannot be reached through Tor and are skipped. Some sites block Tor exit nodes.
    </div>

    <div class="chips" style="justify-content:flex-end">
      <button class="btn" onclick={close}>close</button>
      {#if on}
        <button class="btn danger" onclick={() => apply(false)} disabled={busy}>turn off</button>
      {:else}
        <button class="btn" onclick={() => apply(true)} disabled={busy}>{busy ? 'starting…' : 'turn on'}</button>
      {/if}
    </div>
  </div>
</div>
