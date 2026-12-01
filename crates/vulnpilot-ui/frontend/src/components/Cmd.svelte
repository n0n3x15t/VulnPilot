<script lang="ts">
  // The "typing a command" header. Text is a plain prop rendered as text.
  let { text }: { text: string } = $props();
</script>

<div class="cmd">
  <span class="g">~$&nbsp;</span>
  <span class="typed" style="--n:{text.length};width:{text.length}ch">{text}</span>
  <span class="g cur">█</span>
</div>
