<script lang="ts" generics="Item">
import type { Snippet } from "svelte";
import Pager from "./Pager.svelte";

type Props = { items: readonly Item[]; length: number; of: string; entry: Snippet<[Item]> };

let { items, length, of, entry }: Props = $props();
let start = $state(0);
</script>

{#if items.length > length}<Pager bind:start {length} total={items.length} {of} />{/if}
{#each items.slice(start, start + length) as item, index (start + index)}
  {@render entry(item)}
{/each}
