<script lang="ts">
import OutsideLink from "./OutsideLink.svelte";
import { cellText } from "./screen-text.ts";
import type { Cell } from "./table.ts";

type Props = { cell: Cell };

let { cell }: Props = $props();
let { code, href, share } = $derived(typeof cell === "string" ? { text: cell } : cell);
let shown = $derived(cellText(cell));
</script>

{#if href}
  <OutsideLink {href} text={shown} />
{:else if code}
  <code>{shown}</code>
{:else}
  {shown}
{/if}
{#if share !== undefined}
  <svg class="share" viewBox="0 0 1 1" preserveAspectRatio="none" aria-hidden="true">
    <rect width={share} height="1" />
  </svg>
{/if}
