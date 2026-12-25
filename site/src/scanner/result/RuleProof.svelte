<script lang="ts">
import type { RuleMatch } from "../../../../shared/report.ts";
import Bytes from "./Bytes.svelte";
import { hexNumber } from "./file-words.ts";
import OutsideLink from "./OutsideLink.svelte";
import { exactText, nameText, screenText, wholeNumber } from "./screen-text.ts";

type Props = { rule: RuleMatch; matchesShown: number };

const gradeWords: Record<RuleMatch["grade"], string> = {
  malicious: "We count it as proof of malware.",
  suspicious: "We count it as a warning sign.",
  ungraded: "We haven't graded it, so it doesn't count.",
};

let { rule, matchesShown }: Props = $props();
let shown = $derived(rule.matches.slice(0, matchesShown));
let more = $derived(rule.total - shown.length);
</script>

<div class="rule">
  <h4><code>{exactText(rule.name)}</code></h4>
  {#if rule.description}<p>{screenText(rule.description)}</p>{/if}
  <p>
    Written by {screenText(rule.author)}, from {exactText(rule.source)}, license {exactText(rule.licence)}.
    <OutsideLink href={rule.url} text="Read the rule" />
  </p>
  <p>{gradeWords[rule.grade]}</p>
  {#if rule.reference}<p>The author points to {screenText(rule.reference)}</p>{/if}
  {#if rule.part}<p>It matched something inside this file: <code>{nameText(rule.part)}</code></p>{/if}
  {#each shown as match, index (index)}
    <Bytes
      place="{exactText(match.pattern)} at {hexNumber(match.offset)}, {wholeNumber(match.length)} bytes"
      hex={match.hex}
      text={match.text}
    />
  {/each}
  {#if more > 0}<p>And in {wholeNumber(more)} more {more === 1 ? "place" : "places"}.</p>{/if}
</div>
