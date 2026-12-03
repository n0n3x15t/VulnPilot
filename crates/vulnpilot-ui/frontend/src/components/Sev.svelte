<script lang="ts">
  import { sevCls, sevText } from '../lib/format';
  import type { Sev } from '../lib/types';
  let { sev, kev = false }: { sev: Sev; kev?: boolean } = $props();
</script>

<span class="sev {sevCls(sev, kev)}">{sevText(sev, kev)}</span>
