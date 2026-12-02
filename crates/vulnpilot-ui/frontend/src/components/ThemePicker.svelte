<script lang="ts">
  // Theme popup. Arrow keys / hover preview a theme live; Enter or click keeps it; Esc puts the old one back.
  import { THEMES, app, applyWindowAppearance, type ThemeId } from '../lib/app.svelte';

  const original = app.theme;
  let index = $state(Math.max(0, THEMES.findIndex((t) => t.id === original)));
  let list: HTMLDivElement | undefined = $state();

  $effect(() => { list?.querySelector<HTMLElement>('[aria-selected=true]')?.focus(); });

  function preview(i: number) {
    index = (i + THEMES.length) % THEMES.length;
    document.documentElement.dataset.theme = THEMES[index].id; // preview only, not saved
    applyWindowAppearance(THEMES[index].id);
  }
  function choose(id: ThemeId) { app.setTheme(id); app.themeOpen = false; }
  function cancel() { document.documentElement.dataset.theme = original; applyWindowAppearance(original); app.themeOpen = false; }

  function onKey(e: KeyboardEvent) {
    if (e.key === 'Escape') { e.preventDefault(); cancel(); }
    else if (e.key === 'ArrowDown' || e.key === 'ArrowRight' || e.key === 'j') { e.preventDefault(); preview(index + 1); }
    else if (e.key === 'ArrowUp' || e.key === 'ArrowLeft' || e.key === 'k') { e.preventDefault(); preview(index - 1); }
    else if (e.key === 'Enter') { e.preventDefault(); choose(THEMES[index].id); }
    else if (/^[1-9]$/.test(e.key) && Number(e.key) <= THEMES.length) { e.preventDefault(); preview(Number(e.key) - 1); choose(THEMES[Number(e.key) - 1].id); }
    else if (e.key === 'Tab') e.preventDefault(); // focus stays on the list
  }
</script>

<svelte:window onkeydown={onKey} />

<div class="scrim" role="presentation" onmousedown={(e) => { if (e.target === e.currentTarget) cancel(); }}>
  <div class="dialog ln" role="dialog" aria-modal="true" aria-labelledby="theme-title">
    <div id="theme-title" class="g" style="font-weight:700;font-size:16px">choose a theme</div>
    <div class="hint" style="margin:4px 0 12px">↑ ↓ to preview · enter to keep · esc to cancel · 1–{THEMES.length} to pick</div>
    <div role="listbox" aria-label="Themes" bind:this={list} style="display:flex;flex-direction:column;gap:8px">
      {#each THEMES as t, i (t.id)}
        <button role="option" aria-selected={i === index} class="themeopt" class:on={i === index} onmouseenter={() => preview(i)} onclick={() => choose(t.id)}>
          <span class="dot" style="background:{t.dot}"></span>
          <span style="flex:1;text-align:left"><b>{t.label}</b><span class="hint" style="display:block">{t.note}</span></span>
          <span class="hint">{i + 1}</span>
          {#if t.id === original}<span class="g">✓</span>{/if}
        </button>
      {/each}
    </div>
  </div>
</div>
