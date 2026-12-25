<script lang="ts">
import CellText from "./CellText.svelte";
import CopyButton from "./CopyButton.svelte";
import { screenText } from "./screen-text.ts";
import type { Fact } from "./section.ts";

type Props = { facts: readonly Fact[] };

let { facts }: Props = $props();
</script>

<dl class="facts">
  {#each facts as { label, value, copy }, index (index)}
    <dt>{screenText(label)}</dt>
    <dd>
      <CellText cell={value} />
      {#if copy}<CopyButton label="Copy" subject={label} text={() => copy} />{/if}
    </dd>
  {/each}
</dl>
