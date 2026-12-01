<script lang="ts">
  import { sevClass, sevLabel } from '../lib/format';
  import type { Sev } from '../lib/types';
  let { sev, kev = false }: { sev: Sev; kev?: boolean } = $props();
</script>

{#if kev}<span class="sev r alarm">KEV</span>{:else}<span class="sev {sevClass[sev]}">{sevLabel[sev]}</span>{/if}
