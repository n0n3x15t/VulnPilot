<script lang="ts">
  // Compact ranked list used on the overview; clicking a row opens it on the Findings screen.
  import { app } from '../lib/app.svelte';
  import { score } from '../lib/format';
  import type { FindingRow } from '../lib/types';
  import Sev from './Sev.svelte';
  let { rows }: { rows: FindingRow[] } = $props();
</script>

<table class="t">
  <thead><tr><th>#</th><th>SCORE</th><th>SEV</th><th>FINDING</th></tr></thead>
  <tbody>
    {#each rows as r, i (r.key)}
      <tr class="click ln" style="animation-delay:{i * 70}ms" onclick={() => app.openFinding(r.key)}>
        <td class="dim">{String(i + 1).padStart(2, '0')}</td>
        <td class="nw">{score(r.score)}</td>
        <td class="nw"><Sev sev={r.severity} kev={r.kev} /></td>
        <td>{r.title} <span class="dim">{r.location}</span></td>
      </tr>
    {/each}
  </tbody>
</table>
