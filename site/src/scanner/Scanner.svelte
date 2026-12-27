<script lang="ts">
import { countScan, lookUpHash } from "./api.ts";
import { backButton } from "./back-button.ts";
import { checkFile } from "./check-file.ts";
import { visibleName } from "./file-name.ts";
import Progress from "./Progress.svelte";
import { currentStep, type LookupProgress, progressSteps } from "./progress-steps.ts";
import { pastedFile, receivedFile } from "./received-file.ts";
import type { Conclusion, ResultPage } from "./result/index.ts";
import Start from "./Start.svelte";
import { prepareEngine, prepareScanner } from "./scan-file.ts";
import type { Scan } from "./scan-state.ts";

type View =
  | { at: "start"; returned: boolean }
  | { at: "scanning"; name: string; progress?: { scan: Scan; lookup: LookupProgress } }
  | { at: "asking" }
  | { at: "result"; Page: typeof ResultPage; conclusion: Conclusion; skipped: number };

class PartMissing extends Error {}

const PART_MISSING =
  "Part of this page didn't load. Check your connection, reload the page and try again.";
const OUR_MISTAKE =
  "Something went wrong on our side, so there is no result. Reload the page and try again.";
const FOLDER = "That is a folder. Choose one file from inside it.";
const TEXT_FIELD = 'input:not([type="file"], [type="checkbox"]), textarea';

let view = $state.raw<View>({ at: "start", returned: false });
let offline = $state(false);
let fileProblem = $state("");
let dragging = $state(false);
let current = new AbortController();

let steps = $derived(
  view.at === "scanning" && view.progress
    ? progressSteps(view.progress.scan, view.progress.lookup)
    : [],
);

prepareScanner();

const loadResultPage = () =>
  import("./result/index.ts").catch((cause: unknown) => {
    throw new PartMissing("the result page didn't load", { cause });
  });

function prepareForFile() {
  prepareEngine();
  prepareForHash();
}

function prepareForHash() {
  loadResultPage().catch(() => {});
}

function begin(next: View): AbortSignal {
  current.abort();
  current = new AbortController();
  fileProblem = "";
  view = next;
  return current.signal;
}

const showStart = () => {
  begin({ at: "start", returned: true });
};

const visit = backButton(showStart);

function openVisit() {
  scrollTo({ top: 0, behavior: "instant" });
  visit.opened();
}

const returnToStart = (problem = "") => {
  showStart();
  fileProblem = problem;
  visit.closed();
};

async function showUnlessReplaced(signal: AbortSignal, work: () => Promise<View>) {
  try {
    const next = await work();
    if (!signal.aborted) view = next;
  } catch (error) {
    if (signal.aborted) return;
    if (!(error instanceof PartMissing)) console.error(error);
    returnToStart(error instanceof PartMissing ? PART_MISSING : OUR_MISTAKE);
  }
}

function startFile(file: File, skipped = 0) {
  const name = visibleName(file.name);
  const signal = begin({ at: "scanning", name });
  openVisit();
  const sendNothing = offline;
  const pageLoading = loadResultPage();
  return showUnlessReplaced(signal, async () => {
    const checking = checkFile(file, {
      offline: sendNothing,
      signal,
      onProgress(scan, lookup) {
        if (!signal.aborted) view = { at: "scanning", name, progress: { scan, lookup } };
      },
    });
    const [{ concludeFile, ResultPage: Page }, { scan, lookup }] = await Promise.all([
      pageLoading,
      checking,
    ]);
    signal.throwIfAborted();
    const conclusion = concludeFile(file, scan, lookup);
    if (!sendNothing) {
      countScan({ verdict: conclusion.result.level, type: scan.report?.file.kind ?? "other" });
    }
    return { at: "result", Page, conclusion, skipped };
  });
}

function startHash(hash: string) {
  const signal = begin({ at: "asking" });
  openVisit();
  return showUnlessReplaced(signal, async () => {
    const [{ concludeHash, ResultPage: Page }, lookup] = await Promise.all([
      loadResultPage(),
      lookUpHash(hash, signal),
    ]);
    return { at: "result", Page, conclusion: concludeHash(hash, lookup), skipped: 0 };
  });
}

function receive(received: ReturnType<typeof receivedFile> | null): boolean {
  if (!received) return false;
  if ("file" in received) startFile(received.file, received.skipped);
  else fileProblem = FOLDER;
  return true;
}

const carriesFiles = (event: DragEvent) => event.dataTransfer?.types.includes("Files") ?? false;

const isTyping = ({ target }: Event) => target instanceof Element && target.matches(TEXT_FIELD);

$effect(() => {
  if (view.at !== "result") return;
  const links = document.querySelectorAll<HTMLAnchorElement>("body > header a, body > footer a");
  for (const link of links) {
    link.target = "_blank";
    link.setAttribute("aria-description", "Opens in a new tab");
  }
  return () => {
    for (const link of links) {
      link.removeAttribute("target");
      link.removeAttribute("aria-description");
    }
  };
});
</script>

<svelte:window
  ondragenter={(event) => {
    if (carriesFiles(event)) prepareForFile();
  }}
  ondragover={(event) => {
    if (!carriesFiles(event)) return;
    event.preventDefault();
    dragging = true;
    fileProblem = "";
  }}
  ondragleave={(event) => {
    if (event.relatedTarget === null) dragging = false;
  }}
  ondrop={(event) => {
    dragging = false;
    if (carriesFiles(event)) event.preventDefault();
    receive(event.dataTransfer && receivedFile(event.dataTransfer));
  }}
  onpaste={(event) => {
    if (isTyping(event)) return;
    if (receive(event.clipboardData && pastedFile(event.clipboardData))) event.preventDefault();
  }}
  onpointerdown={() => {
    if (view.at !== "start") fileProblem = "";
  }}
  onpopstate={(event) => visit.moved(event.state)}
/>

<p class="visually-hidden" role="status">{currentStep(steps)}</p>
{#if view.at === "result"}
  {@const { Page, conclusion, skipped } = view}
  {#key conclusion}
    <svelte:boundary onerror={(error) => console.error(error)}>
      <Page {conclusion} {skipped} again={() => returnToStart()} />
      {#snippet failed()}
        <section class="answer result-answer" data-level={conclusion.result.level}>
          <h1 tabindex="-1" {@attach (heading) => heading.focus()}>{conclusion.result.title}</h1>
          <div class="stack">
            <p class="lead">{conclusion.result.summary}</p>
            <p>Our page couldn't show the rest of the result.</p>
            <button type="button" onclick={() => returnToStart()}>Check another file</button>
          </div>
        </section>
      {/snippet}
    </svelte:boundary>
  {/key}
{:else if view.at === "scanning"}
  <Progress
    title="Checking"
    subject={view.name}
    {steps}
    fraction={view.progress?.scan.hashes ? undefined : view.progress?.scan.fractionRead || undefined}
    hashes={view.progress?.scan.hashes}
    stop={() => returnToStart()}
  />
{:else if view.at === "asking"}
  <Progress title="Looking it up" stop={() => returnToStart()} />
{:else}
  <Start
    bind:offline
    {fileProblem}
    {dragging}
    takesFocus={view.returned}
    onfile={(file) => startFile(file)}
    onhash={startHash}
    onfiletouched={prepareForFile}
    onhashtouched={prepareForHash}
  />
{/if}
{#if dragging}
  <p class="drop-hint">Drop the file to check it</p>
{:else if fileProblem && view.at !== "start"}
  <p class="drop-hint" role="alert">{fileProblem}</p>
{/if}
