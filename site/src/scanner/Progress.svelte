<script lang="ts">
import WorkingCube from "../logo/WorkingCube.svelte";
import type { Hashes } from "./messages.ts";
import type { ProgressStep } from "./progress-steps.ts";

type Props = {
  title: string;
  subject?: string;
  steps?: readonly ProgressStep[];
  fraction?: number | undefined;
  hashes?: Hashes | undefined;
  stop: () => void;
};

let { title, subject, steps = [], fraction, hashes, stop }: Props = $props();

let fingerprints = $derived(
  hashes
    ? [
        { label: "SHA-256", value: hashes.sha256 },
        { label: "SHA-1", value: hashes.sha1 },
        { label: "MD5", value: hashes.md5 ?? "" },
      ]
    : [],
);
</script>

<section class="desk progress">
  <h1 tabindex="-1" {@attach (heading) => heading.focus()}>{title}</h1>
  <WorkingCube />
  {#if subject}<p class="entry-name">{subject}</p>{/if}
  <progress aria-label={title} max="1" value={fraction}></progress>
  <div class="halves">
    <div class="stack">
      {#if steps.length > 0}
        <ol class="plain progress-steps">
          {#each steps as { label, state, detail } (label)}
            <li data-state={state}><span>{label}</span> <span>{detail}</span></li>
          {/each}
        </ol>
      {/if}
      <button class="quiet" type="button" onclick={stop}>Stop</button>
    </div>
    {#if hashes}
      <dl class="facts">
        {#each fingerprints as { label, value } (label)}
          <dt>{label}</dt>
          <dd><code>{value}</code></dd>
        {/each}
      </dl>
    {/if}
  </div>
</section>
