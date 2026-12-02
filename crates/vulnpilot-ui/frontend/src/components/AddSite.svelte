<script lang="ts">
  // "Add a site to test" dialog. Adding a site widens the scope file, so it needs an explicit confirmation
  // that the user owns the site or has permission. Scans and recon still go through the ownership gate.
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import type { AddTargetResult } from '../lib/types';

  let url = $state('');
  let confirmed = $state(false);
  let activeOk = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let done = $state<AddTargetResult | null>(null);
  let input: HTMLInputElement | undefined = $state();
  let dialog: HTMLDivElement | undefined = $state();

  $effect(() => { input?.focus(); });

  function close() { app.addOpen = false; }

  async function submit() {
    if (busy || !url.trim() || !confirmed) return;
    busy = true; error = null;
    try {
      done = await api.addTarget(url, activeOk);
      app.version++;
    } catch (e) { error = String(e); }
    finally { busy = false; }
  }

  function scanNow() {
    if (!done) return;
    const host = done.host;
    close();
    app.go('scan');
    app.start({ hosts: [host], active: false, nuclei: true });
  }
  function reconNow() { close(); app.reconHost = done?.host ?? null; app.go('recon'); }
  function showRecord() { close(); app.go('targets'); }

  function onKey(e: KeyboardEvent) {
    if (e.key === 'Escape') { e.preventDefault(); close(); return; }
    if (e.key === 'Tab' && dialog) { // keep focus inside the dialog
      const f = [...dialog.querySelectorAll<HTMLElement>('input,button')].filter((x) => !(x as HTMLInputElement).disabled);
      if (!f.length) return;
      const first = f[0], last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  }
</script>

<svelte:window onkeydown={onKey} />

<div class="scrim" role="presentation" onmousedown={(e) => { if (e.target === e.currentTarget) close(); }}>
  <div class="dialog ln" role="dialog" aria-modal="true" aria-labelledby="add-title" bind:this={dialog}>
    <div id="add-title" class="g" style="font-weight:700;font-size:16px">▲ add a site to test</div>

    {#if !done}
      <form onsubmit={(e) => { e.preventDefault(); submit(); }} style="display:flex;flex-direction:column;gap:12px;margin-top:12px">
        <label style="display:flex;flex-direction:column;gap:6px">
          <span class="hint">WEBSITE ADDRESS</span>
          <input type="text" bind:this={input} bind:value={url} placeholder="https://example.com" autocomplete="off" spellcheck="false" aria-label="Website address" aria-invalid={error ? 'true' : undefined} />
        </label>
        <label style="display:flex;gap:10px;align-items:flex-start">
          <input type="checkbox" bind:checked={confirmed} />
          <span>I own this site or have <b>written permission</b> to test it.<span class="hint" style="display:block">VulnPilot only scans sites you list. Adding it writes it to your scope file.</span></span>
        </label>
        <label style="display:flex;gap:10px;align-items:flex-start">
          <input type="checkbox" bind:checked={activeOk} />
          <span>allow active checks here <span class="hint" style="display:block">Optional. Still needs <span class="k">--active</span> on each scan. Never logs in or brute-forces.</span></span>
        </label>
        {#if error}<div class="err" role="alert" style="overflow-wrap:anywhere">✖ {error}</div>{/if}
        <div class="chips" style="justify-content:flex-end">
          <button type="button" class="btn" onclick={close}>cancel</button>
          <button type="submit" class="btn" disabled={busy || !url.trim() || !confirmed}>{busy ? 'adding…' : 'add site'}</button>
        </div>
      </form>
    {:else}
      <div style="margin-top:12px;display:flex;flex-direction:column;gap:10px">
        <div class="g">{done.added ? '✓ added' : '● already in scope:'} <span style="color:var(--fg);overflow-wrap:anywhere">{done.scheme}://{done.host}</span></div>
        {#if done.needs_ownership_proof}
          <div class="hint">Scope requires proof of ownership. Publish the DNS TXT record first (open the record), otherwise a scan will skip this host. Recon is gated the same way.</div>
        {/if}
        <div class="chips" style="justify-content:flex-end">
          {#if done.needs_ownership_proof}<button class="btn" onclick={showRecord}>show DNS record</button>{/if}
          <button class="btn" onclick={reconNow}>recon</button>
          <button class="btn" onclick={scanNow}>scan now</button>
          <button class="btn" onclick={close}>done</button>
        </div>
      </div>
    {/if}
  </div>
</div>
