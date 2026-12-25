<script lang="ts">
type Props = { label: string; subject?: string; text: () => string };

let { label, subject, text }: Props = $props();
let outcome = $state("");

async function copy() {
  try {
    await navigator.clipboard.writeText(text());
    outcome = "Copied";
  } catch {
    outcome = "Your browser didn't allow copying";
  }
}
</script>

<span class="copy">
  <button class="small" type="button" onclick={copy} onblur={() => (outcome = "")}>
    {label}{#if subject}<span class="visually-hidden"> {subject}</span>{/if}
  </button>
  <span role="status">{outcome}</span>
</span>
