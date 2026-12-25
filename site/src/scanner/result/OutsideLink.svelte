<script lang="ts">
import { isSafeTarget } from "./link-target.ts";

type Props = { href: string; text: string };

let { href, text }: Props = $props();
</script>

{#if isSafeTarget(href, location.origin)}
  <a {href} target="_blank" rel="noreferrer">{text}<span class="visually-hidden"> (opens in a new tab)</span></a>
{:else}
  {text}
{/if}
