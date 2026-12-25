<script lang="ts">
import type { ExportedScan } from "../../export/verdict.ts";
import CodeListing from "./CodeListing.svelte";
import CopyButton from "./CopyButton.svelte";
import DataTable from "./DataTable.svelte";
import Exports from "./Exports.svelte";
import FactList from "./FactList.svelte";
import PagedList from "./PagedList.svelte";
import RuleProof from "./RuleProof.svelte";
import { wholeNumber } from "./screen-text.ts";
import { type Checked, sectionsOf } from "./sections.ts";

type Props = { checked: Checked; scan: ExportedScan };

const LISTINGS_SHOWN = 5;
const RULES_SHOWN = 50;
const MATCHES_SHOWN = 20;

let { checked, scan }: Props = $props();
let sections = $derived(sectionsOf(checked));
</script>

<section class="everything" aria-labelledby="everything">
  <div class="band raised halves">
    <div class="stack">
      <h2 class="big" id="everything">Everything we found</h2>
      <p class="lead">The full detail, for researchers. You don't need it to follow the steps above.</p>
    </div>
    <Exports {scan} />
  </div>
  <div class="band found">
    <nav class="found-index" aria-label="Everything we found">
      <ul class="plain">
        {#each sections as { id, title, count } (id)}
          <li>
            <a href="#found-{id}">{title}</a>
            {#if count !== undefined}<span class="aside">{wholeNumber(count)}</span>{/if}
          </li>
        {/each}
      </ul>
    </nav>
    <div class="found-sections">
      {#each sections as { id, title, blocks } (id)}
        <section id="found-{id}">
          <h3>{title}</h3>
          {#each blocks as block, index (index)}
            {#if block.kind === "table"}
              <DataTable table={block} />
            {:else if block.kind === "facts"}
              <FactList facts={block.facts} />
            {:else if block.kind === "code"}
              <PagedList items={block.listings} length={LISTINGS_SHOWN} of={title}>
                {#snippet entry(code)}<CodeListing {code} />{/snippet}
              </PagedList>
            {:else if block.kind === "rules"}
              <PagedList items={block.rules} length={RULES_SHOWN} of={title}>
                {#snippet entry(rule)}<RuleProof {rule} matchesShown={MATCHES_SHOWN} />{/snippet}
              </PagedList>
            {:else if block.kind === "copy"}
              <div class="controls">
                {#each block.choices as { label, text } (label)}<CopyButton {label} {text} />{/each}
              </div>
            {:else}
              <p>{block.text}</p>
            {/if}
          {/each}
        </section>
      {/each}
    </div>
  </div>
</section>
