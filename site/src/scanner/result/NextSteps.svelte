<script lang="ts">
import { type Step, type StepTime, stepHeadings } from "../../verdict/index.ts";
import OutsideLink from "./OutsideLink.svelte";
import { siteHas } from "./site-pages.ts";

type Props = { steps: readonly Step[] };

let { steps }: Props = $props();

const times = Object.keys(stepHeadings) as StepTime[];
let groups = $derived(
  times
    .map((when) => ({ when, steps: steps.filter((step) => step.when === when) }))
    .filter((group) => group.steps.length > 0),
);
</script>

{#each groups as group (group.when)}
  <h3>{stepHeadings[group.when]}</h3>
  <ol>
    {#each group.steps as { text, guide, onPhone } (text)}
      <li>
        {#if guide && siteHas(`/guides/${guide}/`)}
          <OutsideLink href="/guides/{guide}/" {text} />{#if onPhone}: <b class="address">{location.host}/guides/{guide}/</b> Then go on here.{/if}
        {:else}
          {text}
        {/if}
      </li>
    {/each}
  </ol>
{/each}
