<script lang="ts">
  // Add a website to the scope file. Needs an explicit "I own this / have permission" confirmation;
  // scans and recon still go through the ownership gate afterwards.
  import { api } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import type { AddTargetResult } from '../lib/types';
  import Dialog from './Dialog.svelte';

  let url = $state('');
  let confirmed = $state(false);
  let activeOk = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let done = $state<AddTargetResult | null>(null);

  const close = () => (app.addOpen = false);
  async function submit() {
    if (busy || !url.trim() || !confirmed) return;
    busy = true; error = null;
    try { done = await api.addTarget(url, activeOk); app.version++; }
    catch (e) { error = String(e); }
    finally { busy = false; }
  }
</script>

<Dialog title="Add a website to test" onclose={close}>
  {#if !done}
    <form onsubmit={(e) => { e.preventDefault(); submit(); }} style="display:flex;flex-direction:column;gap:12px">
      <label style="display:flex;flex-direction:column;gap:6px">
        <span class="lbl">Website address</span>
        <span class="field"><input type="text" data-autofocus bind:value={url} placeholder="https://example.com" autocomplete="off" spellcheck="false" aria-label="Website address" /></span>
      </label>
      <label style="display:flex;gap:10px;align-items:flex-start">
        <input type="checkbox" bind:checked={confirmed} />
        <span>I own this site or have <b>written permission</b> to test it.<span class="sub">VulnPilot only contacts sites you list. Adding it writes it to your scope file.</span></span>
      </label>
      <label style="display:flex;gap:10px;align-items:flex-start">
        <input type="checkbox" bind:checked={activeOk} />
        <span>Allow active checks on this site<span class="sub">Optional. They still only run when you turn them on for a scan, and never log in or brute-force.</span></span>
      </label>
      {#if error}<div class="err" role="alert">✖ {error}</div>{/if}
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button type="button" class="btn" onclick={close}>Cancel</button>
        <button type="submit" class="btn primary" disabled={busy || !url.trim() || !confirmed}>{busy ? 'Adding…' : 'Add site'}</button>
      </div>
    </form>
  {:else}
    <div class={done.added ? 't-good' : 't-dim'}>{done.added ? '✓ Added' : 'Already in scope:'} <span class="mono" style="color:var(--fg)">{done.scheme}://{done.host}</span></div>
    {#if done.needs_ownership_proof}<div class="t-dim">Ownership proof is required. Publish its DNS record first, or scans will skip this site.</div>{/if}
    <div style="display:flex;justify-content:flex-end;flex-wrap:wrap;gap:8px">
      {#if done.needs_ownership_proof}<button class="btn" onclick={() => { close(); app.openSite(done!.host, 'targets'); }}>Show DNS record</button>{/if}
      <button class="btn" onclick={() => { close(); app.openSite(done!.host, 'recon'); }}>Recon</button>
      <button class="btn primary" onclick={() => { const h = done!.host; close(); app.start({ hosts: [h], active: false, nuclei: true }); }}>Scan now</button>
      <button class="btn" onclick={close}>Done</button>
    </div>
  {/if}
</Dialog>
