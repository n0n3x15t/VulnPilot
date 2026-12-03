<script lang="ts">
  // Modal shell: scrim, Escape to close, focus kept inside, first field focused.
  import type { Snippet } from 'svelte';
  let { title, onclose, children, footer, wide = false }: { title: string; onclose: () => void; children: Snippet; footer?: Snippet; wide?: boolean } = $props();
  let box: HTMLDivElement | undefined = $state();

  $effect(() => {
    const body = box?.querySelector('.db');
    const first = body?.querySelector<HTMLElement>('[data-autofocus]') ?? body?.querySelector<HTMLElement>('input:not([type=checkbox]):not([type=radio]), [role=option][aria-selected=true], button') ?? box?.querySelector<HTMLElement>('button');
    first?.focus();
  });

  function onKey(e: KeyboardEvent) {
    if (e.key === 'Escape') { e.preventDefault(); onclose(); return; }
    if (e.key === 'Tab' && box) {
      const f = [...box.querySelectorAll<HTMLElement>('input,button,select,a[href]')].filter((x) => !(x as HTMLInputElement).disabled);
      if (!f.length) return;
      const [first, last] = [f[0], f[f.length - 1]];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  }
</script>

<svelte:window onkeydown={onKey} />

<div class="scrim" role="presentation" onmousedown={(e) => { if (e.target === e.currentTarget) onclose(); }}>
  <div class="dialog" style={wide ? 'width:min(640px,94vw)' : ''} role="dialog" aria-modal="true" aria-label={title} bind:this={box}>
    <div class="dh"><h2>{title}</h2><button class="btn" style="margin-left:auto" onclick={onclose} aria-label="Close">Esc</button></div>
    <div class="db">{@render children()}</div>
    {#if footer}<div class="df">{@render footer()}</div>{/if}
  </div>
</div>
