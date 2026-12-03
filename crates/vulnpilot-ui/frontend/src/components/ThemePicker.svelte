<script lang="ts">
  // Theme popup: arrows / hover preview live, Enter or click keeps, Esc restores, 1-4 pick.
  import { THEMES, app, applyWindowAppearance, type ThemeId } from '../lib/app.svelte';
  import Dialog from './Dialog.svelte';

  const original = app.theme;
  let index = $state(Math.max(0, THEMES.findIndex((t) => t.id === original)));

  function preview(i: number) {
    index = (i + THEMES.length) % THEMES.length;
    document.documentElement.dataset.theme = THEMES[index].id;
    applyWindowAppearance(THEMES[index].id);
  }
  function choose(id: ThemeId) { app.setTheme(id); app.themeOpen = false; }
  function cancel() { document.documentElement.dataset.theme = original; applyWindowAppearance(original); app.themeOpen = false; }
  function onKey(e: KeyboardEvent) {
    if (e.key === 'ArrowDown' || e.key === 'ArrowRight') { e.preventDefault(); preview(index + 1); }
    else if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') { e.preventDefault(); preview(index - 1); }
    else if (e.key === 'Enter') { e.preventDefault(); choose(THEMES[index].id); }
    else if (/^[1-9]$/.test(e.key) && Number(e.key) <= THEMES.length) { e.preventDefault(); choose(THEMES[Number(e.key) - 1].id); }
  }
</script>

<svelte:window onkeydown={onKey} />

<Dialog title="Theme" onclose={cancel}>
  <div class="t-mute" style="font-size:12px">↑ ↓ preview · Enter keep · Esc cancel · 1–{THEMES.length} pick</div>
  <div role="listbox" aria-label="Themes" style="display:flex;flex-direction:column;gap:8px">
    {#each THEMES as t, i (t.id)}
      <button role="option" aria-selected={i === index} class="opt" class:on={i === index} onmouseenter={() => preview(i)} onclick={() => choose(t.id)}>
        <span style="width:18px;height:18px;border-radius:50%;background:{t.dot};flex:none"></span>
        <span style="flex:1"><b>{t.label}</b><span class="sub">{t.note}</span></span>
        <kbd>{i + 1}</kbd>
        {#if t.id === original}<span class="t-acc">✓</span>{/if}
      </button>
    {/each}
  </div>
</Dialog>
