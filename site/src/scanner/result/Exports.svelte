<script lang="ts">
import type { Indicator } from "../../../../shared/report.ts";
import { downloadName } from "../../export/download-name.ts";
import { toJson } from "../../export/json.ts";
import { toStix } from "../../export/stix.ts";
import type { ExportedScan } from "../../export/verdict.ts";

type Props = { scan: ExportedScan };

const NETWORK_KINDS: Indicator["kind"][] = ["url", "domain", "ipv4", "ipv6", "email"];

let { scan }: Props = $props();
let failed = $state(false);
let holdsAddresses = $derived(
  scan.report.indicators.some(({ kind }) => NETWORK_KINDS.includes(kind)),
);

const kinds = {
  json: { type: "application/json", write: toJson },
  stix: { type: "application/stix+json;version=2.1", write: toStix },
};

function save(text: string, name: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

async function download(kind: keyof typeof kinds) {
  failed = false;
  const { type, write } = kinds[kind];
  try {
    save(await write(scan), downloadName(scan.report, kind), type);
  } catch (error) {
    console.error(error);
    failed = true;
  }
}
</script>

<div class="stack">
  <div class="buttons">
    <button type="button" onclick={() => download("json")}>Save the full report (JSON)</button>
    <button type="button" onclick={() => download("stix")}>Save the indicators (STIX 2.1)</button>
  </div>
  {#if holdsAddresses}
    <p>Both files hold real, working addresses. Don't open the addresses in them.</p>
  {/if}
  <p>Your browser writes the files, so nothing is sent.</p>
  <p class="problem" role="alert">{failed ? "We couldn't write that file. Try the other one." : ""}</p>
</div>
