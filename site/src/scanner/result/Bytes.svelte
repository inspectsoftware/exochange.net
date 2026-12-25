<script lang="ts">
import { screenText } from "./screen-text.ts";

type Props = { place: string; hex: string; text: string };

let { place, hex, text }: Props = $props();
let bytes = $derived(hex.match(/../g)?.join(" ") ?? "");
</script>

<div class="bytes">
  <p>{place}</p>
  <code>{bytes}</code>
  <code>{screenText(text)}</code>
</div>
