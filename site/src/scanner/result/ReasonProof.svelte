<script lang="ts">
import type { ProofItem } from "../../verdict/index.ts";
import Bytes from "./Bytes.svelte";
import { hexNumber } from "./file-words.ts";
import OutsideLink from "./OutsideLink.svelte";
import RuleProof from "./RuleProof.svelte";
import { exactText, LONGEST_NAME, nameText, screenCode, screenText } from "./screen-text.ts";

type Props = { proof: readonly ProofItem[] };

const ITEMS_SHOWN = 6;
const MATCHES_SHOWN = 3;

let { proof }: Props = $props();
let shown = $derived(proof.slice(0, ITEMS_SHOWN));
let more = $derived(proof.length - shown.length);

const inOrigin = (origin: string | undefined) =>
  origin ? ` in ${nameText(origin, LONGEST_NAME)}` : "";
</script>

{#each shown as item, index (index)}
  {#if item.from === "lookup"}
    <div class="listed">
      <p>{screenText(item.fact)}</p>
      <p>
        <OutsideLink href={item.link} text="See it at {item.source}" />.
        That shows them the file's fingerprint.
      </p>
    </div>
  {:else if item.rule}
    <RuleProof rule={item.rule} matchesShown={MATCHES_SHOWN} />
  {:else if item.evidence.kind === "rule"}
    <p>Rule <code>{exactText(item.evidence.rule)}</code></p>
  {:else if item.evidence.kind === "bytes"}
    <Bytes
      place="At {hexNumber(item.evidence.offset)}{inOrigin(item.evidence.origin)}"
      hex={item.evidence.hex}
      text={item.evidence.text}
    />
  {:else if item.evidence.kind === "code"}
    <div class="bytes">
      <p>
        {item.evidence.line === undefined ? "Found" : `Line ${item.evidence.line}`}{inOrigin(item.evidence.origin)}
      </p>
      <code>{screenCode(item.evidence.text)}</code>
    </div>
  {:else}
    <dl class="facts">
      <dt>{screenText(item.evidence.label)}</dt>
      <dd>{screenText(item.evidence.value)}</dd>
    </dl>
  {/if}
{/each}
{#if more > 0}<p>And {more} more like {more === 1 ? "this" : "these"}.</p>{/if}
