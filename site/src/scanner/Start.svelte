<script lang="ts">
import { findHash } from "./hash-text.ts";

type Props = {
  offline: boolean;
  fileProblem: string;
  dragging: boolean;
  takesFocus: boolean;
  onfile: (file: File) => void;
  onhash: (hash: string) => void;
  onfiletouched: () => void;
  onhashtouched: () => void;
};

let {
  offline = $bindable(),
  fileProblem,
  dragging,
  takesFocus,
  onfile,
  onhash,
  onfiletouched,
  onhashtouched,
}: Props = $props();

let hashText = $state("");
let hashProblem = $state("");
let hashField = $state<HTMLInputElement>();
let picker = $state<HTMLInputElement>();
let pickerInView = $state(true);

function watchPicker(element: Element) {
  const observer = new IntersectionObserver((changes) => {
    pickerInView = changes.at(-1)?.isIntersecting ?? true;
  });
  observer.observe(element);
  return () => observer.disconnect();
}

function choose({ currentTarget }: { currentTarget: HTMLInputElement }) {
  const [file] = currentTarget.files ?? [];
  if (file) onfile(file);
}

function reject(problem: string) {
  hashProblem = problem;
  hashField?.focus();
}

function lookUp(event: SubmitEvent) {
  event.preventDefault();
  const search = findHash(hashText);
  if ("problem" in search) {
    return reject(
      search.problem === "several"
        ? "Paste one fingerprint at a time."
        : "That isn't a fingerprint. It should be 32, 40 or 64 characters, using only 0-9 and a-f.",
    );
  }
  if (offline) {
    return reject("Turn off Offline check first, because a lookup sends the fingerprint.");
  }
  onhash(search.found);
}
</script>

<section class="start" class:dragging>
  <div class="stack">
    <h1 tabindex="-1" {@attach takesFocus && ((heading) => heading.focus())}>Do not open that file.</h1>
    <p class="lead">
      Check it for malware here first. The scanner reads it inside your browser and never runs it.
    </p>
    <p>Already opened it? <a href="/guides/">What to do now</a></p>
  </div>
  <div class="stack">
    <div class="choose" {@attach watchPicker}>
      <input
        id="file"
        class="visually-hidden"
        type="file"
        aria-describedby="file-help"
        bind:this={picker}
        onchange={choose}
        onfocus={onfiletouched}
      />
      <label class="button" for="file" onpointerenter={onfiletouched}>Choose a file</label>
      <p id="file-help"><span class="for-computers">Or drop it anywhere on this page.</span> Any type, up to 2 GB.</p>
    </div>
    <p class="problem" role="alert">{fileProblem}</p>
    <p>
      Email attachment? Save it without opening it, then choose it here.
      {#if offline}
        Nothing about your file is sent, so we won't check the known-malware lists. The page may still
        download the scanner itself.
      {:else}
        The file stays on your device. We send only its fingerprint, a code worked out from its
        contents, to look it up in lists of known malware.
      {/if}
    </p>
    <label class="option">
      <input type="checkbox" bind:checked={offline} onchange={onfiletouched} />
      Offline check: send nothing about the file
    </label>
    <form onsubmit={lookUp} novalidate>
      <label for="hash">Or paste the file's fingerprint (MD5, SHA-1 or SHA-256)</label>
      <div class="row">
        <input
          id="hash"
          type="text"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          bind:this={hashField}
          bind:value={hashText}
          onfocus={onhashtouched}
          aria-invalid={hashProblem !== ""}
          aria-describedby="hash-problem"
        />
        <button class="quiet">Look up</button>
      </div>
      <p class="problem" id="hash-problem" role="alert">{hashProblem}</p>
    </form>
  </div>
  {#if !pickerInView}
    <div class="dock">
      <p>{fileProblem || "Is this file malware?"}</p>
      <button
        class="button"
        type="button"
        onpointerenter={onfiletouched}
        onfocus={onfiletouched}
        onclick={() => picker?.click()}>Choose a file</button
      >
    </div>
  {/if}
</section>
