<script lang="ts">
import CopyButton from "./CopyButton.svelte";
import Pager from "./Pager.svelte";
import { exactText, LONGEST_NAME, screenCode, screenText } from "./screen-text.ts";
import { focusableWhenItScrolls } from "./scroll-region.ts";
import type { Code } from "./section.ts";

type Props = { code: Code };

const LINES_SHOWN = 200;
const LONGEST_NOTE = 300;

let { code }: Props = $props();
let start = $state(0);

let lines = $derived(code.source.split(/\r\n|\r|\n/));
let shown = $derived(lines.slice(start, start + LINES_SHOWN));
let title = $derived(exactText(code.title, LONGEST_NAME));
</script>

<div class="listing">
  <h4>{title}</h4>
  {#if code.note}<p>{screenText(code.note, LONGEST_NOTE)}</p>{/if}
  {#if code.truncated}<p>The rest is cut off here, because it is longer than we keep.</p>{/if}
  <div class="controls">
    {#if lines.length > LINES_SHOWN}
      <Pager bind:start length={LINES_SHOWN} total={lines.length} of={title} />
    {/if}
    <CopyButton label="Copy the real code" subject={title} text={() => code.source} />
  </div>
  <div class="scroller" role="region" aria-label={title} {@attach focusableWhenItScrolls}>
    <ol class="lines" start={start + 1}>
      {#each shown as line, index (start + index)}<li>{screenCode(line)}</li>{/each}
    </ol>
  </div>
</div>
