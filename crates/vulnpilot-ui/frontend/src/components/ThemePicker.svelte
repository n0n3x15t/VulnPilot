<script lang="ts">
  // Theme popup, grouped by family. Arrows / hover preview live, Enter or click keeps, Esc restores.
  import { THEMES, app, applyWindowAppearance, type ThemeId } from '../lib/app.svelte';
  import Dialog from './Dialog.svelte';

  const original = app.theme;
  let index = $state(Math.max(0, THEMES.findIndex((t) => t.id === original)));

  // Families in registry order, each holding its themes (dark first) with their flat index for keyboard nav.
  const families = (() => {
    const out: { name: string; items: { t: (typeof THEMES)[number]; i: number }[] }[] = [];
    THEMES.forEach((t, i) => {
      let f = out.find((x) => x.name === t.family);
      if (!f) out.push((f = { name: t.family, items: [] }));
      f.items.push({ t, i });
    });
    return out;
  })();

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
  }
</script>

<svelte:window onkeydown={onKey} />

<Dialog title="Theme" onclose={cancel}>
  <div class="t-mute" style="font-size:13.5px">↑ ↓ preview · Enter keep · Esc cancel</div>
  <div role="listbox" aria-label="Themes" class="themes">
    {#each families as f (f.name)}
      <div class="fam">
        <div class="famname">{f.name}</div>
        <div class="famrow">
          {#each f.items as { t, i } (t.id)}
            <button role="option" aria-selected={i === index} class="opt" class:on={i === index} onmouseenter={() => preview(i)} onclick={() => choose(t.id)}>
              <span class="swatch" style="background:{t.bg};border-color:{t.dot}"><i style="background:{t.dot}"></i></span>
              <span class="lab"><b>{t.label}</b><span class="sub">{t.dark ? 'dark' : 'light'}{t.id === original ? ' · current' : ''}</span></span>
            </button>
          {/each}
        </div>
      </div>
    {/each}
  </div>
</Dialog>

<style>
  .themes { display: flex; flex-direction: column; gap: 12px; }
  .famname { font-size: 11px; letter-spacing: .1em; text-transform: uppercase; color: var(--mute); font-weight: 700; margin-bottom: 5px; }
  .famrow { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  .famrow:has(.opt:only-child) { grid-template-columns: 1fr; }
  .opt { min-height: 46px; }
  .swatch { width: 26px; height: 26px; border-radius: 7px; border: 2px solid; flex: none; display: grid; place-items: center; }
  .swatch i { width: 10px; height: 10px; border-radius: 3px; display: block; }
  .lab { flex: 1; min-width: 0; }
  .lab b { font-size: 14px; }
</style>
