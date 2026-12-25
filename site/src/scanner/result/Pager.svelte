<script lang="ts">
import { wholeNumber } from "./screen-text.ts";

type Props = { start: number; length: number; total: number; of: string };

let { start = $bindable(), length, total, of }: Props = $props();
let end = $derived(Math.min(start + length, total));
</script>

<div class="pager">
  <p role="status">
    {#if total === 0}
      Nothing matches
    {:else}
      {wholeNumber(start + 1)} to {wholeNumber(end)} of {wholeNumber(total)}
    {/if}
  </p>
  {#if total > length}
    <button
      class="small"
      type="button"
      aria-disabled={start === 0}
      onclick={() => (start = Math.max(0, start - length))}
    >
      Previous {length}<span class="visually-hidden">, {of}</span>
    </button>
    <button
      class="small"
      type="button"
      aria-disabled={end === total}
      onclick={() => (start = end < total ? end : start)}
    >
      Next {length}<span class="visually-hidden">, {of}</span>
    </button>
  {/if}
</div>
