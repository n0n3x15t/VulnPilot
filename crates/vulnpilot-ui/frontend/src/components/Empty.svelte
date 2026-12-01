<script lang="ts">
  let { text, error = false }: { text: string; error?: boolean } = $props();
</script>

<div class:err={error} class:dim={!error} style="padding:10px 4px">{error ? '✖ ' : '› '}{text}</div>
