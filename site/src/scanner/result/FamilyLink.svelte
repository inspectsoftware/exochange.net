<script lang="ts">
import { type FamilySlug, families } from "../../../../shared/families.ts";
import OutsideLink from "./OutsideLink.svelte";

type Props = { family: FamilySlug; hasPage: boolean };

let { family, hasPage }: Props = $props();
let { name, attack } = $derived(families[family]);
</script>

{#if hasPage}
  <p class="entry-name"><OutsideLink href="/families/{family}/" text="What {name} does and how it gets in" /></p>
{:else}
  {#each attack as software (software)}
    <p>
      <OutsideLink
        href="https://attack.mitre.org/software/{software}/"
        text="{name} in MITRE ATT&CK ({software})"
      />
    </p>
  {/each}
{/if}
