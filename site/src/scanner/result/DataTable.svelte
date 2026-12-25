<script lang="ts">
import CellText from "./CellText.svelte";
import CopyButton from "./CopyButton.svelte";
import Pager from "./Pager.svelte";
import { focusableWhenItScrolls } from "./scroll-region.ts";
import type { Table } from "./table.ts";

type Props = { table: Table };

const ROWS_SHOWN = 200;
const FEW_ROWS = 10;
const ROWS_THAT_FIT_A_PAGE = 40;

let { table }: Props = $props();
let query = $state("");
let choice = $state("");
let start = $state(0);
const id = $props.id();

let rows = $derived(table.find(query, choice));
let shown = $derived(rows.page(start, ROWS_SHOWN));
let large = $derived(table.total > FEW_ROWS);

const backToFirst = () => {
  start = 0;
};
</script>

{#if table.note}<p>{table.note}</p>{/if}
<div class="controls">
  {#if large}
    {#if table.search}
      <div class="control">
        <label for="{id}-search">{table.search}</label>
        <input
          id="{id}-search"
          type="search"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          bind:value={query}
          oninput={backToFirst}
        />
      </div>
    {/if}
    {#if table.filter}
      <div class="control">
        <label for="{id}-filter">{table.filter.label}</label>
        <select id="{id}-filter" bind:value={choice} onchange={backToFirst}>
          <option value="">All</option>
          {#each table.filter.choices as option (option)}<option>{option}</option>{/each}
        </select>
      </div>
    {/if}
    <Pager bind:start length={ROWS_SHOWN} total={rows.total} of={table.caption} />
  {/if}
  <CopyButton label="Copy as text" subject={table.caption} text={() => table.asText(query, choice)} />
</div>
<div
  class="scroller"
  data-long={shown.length > ROWS_THAT_FIT_A_PAGE || undefined}
  role="region"
  aria-label={table.caption}
  {@attach focusableWhenItScrolls}
>
  <table>
    <thead>
      <tr>
        {#each table.heads as { text } (text)}<th scope="col">{text}</th>{/each}
      </tr>
    </thead>
    <tbody>
      {#each shown as row, index (index)}
        <tr>
          {#each row as cell, column (column)}
            <td class:wide={table.heads[column]?.wide}><CellText {cell} /></td>
          {/each}
        </tr>
      {/each}
    </tbody>
  </table>
</div>
