<script lang="ts">
import { tick } from "svelte";
import type { ExportedScan } from "../../export/verdict.ts";
import type { Note } from "../../verdict/index.ts";
import Everything from "./Everything.svelte";
import FactList from "./FactList.svelte";
import FamilyLink from "./FamilyLink.svelte";
import { formatNames, sizeText } from "./file-words.ts";
import type { Conclusion } from "./index.ts";
import NextSteps from "./NextSteps.svelte";
import OutsideLink from "./OutsideLink.svelte";
import ReasonProof from "./ReasonProof.svelte";
import { exactText } from "./screen-text.ts";
import { fileFacts, hashFacts } from "./sections.ts";
import { ruleCheck } from "./what-we-checked.ts";

type Props = { conclusion: Conclusion; skipped: number; again: () => void };

let { conclusion, skipped, again }: Props = $props();
let { result, checked, lookup, problem, at } = $derived(conclusion);
let { file, report, hashes } = $derived(checked);
let hash = $derived(hashes.sha256 ?? hashes.sha1 ?? hashes.md5);
let ownCheck = $derived(ruleCheck(report));
let checks = $derived<Note[]>([
  ...(ownCheck === undefined ? [] : [{ text: ownCheck, proof: [] }]),
  ...result.notes,
]);
let hasReasons = $derived(result.reasons.length > 0);
let hasProof = $derived(hasReasons || checks.some(({ proof }) => proof.length > 0));
let scan = $derived<ExportedScan | undefined>(
  report && { report, verdict: result, lookup, ...(problem && { problem }), scannedAt: at },
);
let accuses = $derived(result.level === "malicious" || result.level === "suspicious");
let proofShown = $state(false);

async function toggleProof({ currentTarget }: { currentTarget: HTMLElement }) {
  const before = currentTarget.getBoundingClientRect().top;
  proofShown = !proofShown;
  await tick();
  scrollBy({ top: currentTarget.getBoundingClientRect().top - before, behavior: "instant" });
}
</script>

<section class="answer result-answer" data-level={result.level}>
  <h1 tabindex="-1" {@attach (heading) => heading.focus()}>{result.title}</h1>
  <div class="halves">
    <div class="stack">
      <p class="lead">{result.summary}</p>
      {#if result.family}<FamilyLink family={result.family} hasPage={result.familyPage} />{/if}
    </div>
    <div class="stack">
      {#if file}
        <p class="entry-name">{exactText(file.name)}</p>
        <p>{report ? `${formatNames[report.file.format]}, ` : ""}{sizeText(file.size)}</p>
      {:else if hash}
        <p>Fingerprint</p>
        <p><code>{hash}</code></p>
      {/if}
      {#if skipped > 0}
        <p>We checked only this file and skipped {skipped} more. Check them one at a time.</p>
      {/if}
      <button type="button" onclick={again}>Check another file</button>
    </div>
  </div>
</section>

<div class="findings" class:with-proof={proofShown}>
  <section class="next" aria-labelledby="next">
    <h2 id="next">What to do now</h2>
    <NextSteps steps={result.steps} />
  </section>
  <section class="why" aria-labelledby="why">
    <h2 id="why">{accuses ? "Why we say this" : hasReasons ? "What we noticed" : "What we checked"}</h2>
    {#if hasProof}
      <button type="button" onclick={toggleProof}>{proofShown ? "Hide the proof" : "Show the proof"}</button>
    {/if}
    {#if hasReasons}
      <ol class="plain reasons">
        {#each result.reasons as { signal, claim, detail, proof } (signal)}
          <li>
            <div class="claim">
              <h3>{claim}</h3>
              <p>{detail}</p>
            </div>
            {#if proofShown}<div class="evidence"><ReasonProof {proof} /></div>{/if}
          </li>
        {/each}
      </ol>
    {/if}
    <div class="checks">
      {#if hasReasons && checks.length > 0}<h3>What else we checked</h3>{/if}
      {#each checks as { text, proof } (text)}
        <p>{text}</p>
        {#if proofShown && proof.length > 0}<div class="evidence"><ReasonProof {proof} /></div>{/if}
      {/each}
      {#if !report && hash}<FactList facts={hashFacts(checked)} />{/if}
    </div>
    {#if hash}
      <div class="second-opinion">
        <h3>A second opinion</h3>
        <p>
          VirusTotal shows what dozens of antivirus programs say about a file.
          <OutsideLink href="https://www.virustotal.com/gui/file/{hash}" text="Look this file up on VirusTotal" />.
          That shows VirusTotal the file's fingerprint, but not the file.
        </p>
      </div>
    {/if}
    <div class="second-opinion">
      <h3>Think this is wrong?</h3>
      <p>
        <OutsideLink href="/disputes/" text="Tell us about a wrong result" />, or read
        <OutsideLink href="/how-it-works/" text="how the scanner decides" />.
      </p>
    </div>
  </section>
  {#if proofShown}
    <section class="checked-file" aria-labelledby="checked-file">
      <h2 id="checked-file">What we checked</h2>
      <FactList facts={fileFacts(checked)} />
    </section>
  {/if}
</div>

{#if scan}<Everything {checked} {scan} />{/if}
