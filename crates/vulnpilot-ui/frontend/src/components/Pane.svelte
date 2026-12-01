<script lang="ts">
  import type { Snippet } from 'svelte';
  let { title, alarm = false, delay = 0, grow = undefined, children }: { title: string; alarm?: boolean; delay?: number; grow?: string | undefined; children: Snippet } = $props();
</script>

<section class="pane ln" class:alarmb={alarm} style="animation-delay:{delay}ms;{grow ? `flex:${grow}` : ''}" aria-label={title}>
  <span class="ttl">{title}</span>
  {@render children()}
</section>
