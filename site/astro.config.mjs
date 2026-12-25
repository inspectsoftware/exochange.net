import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "astro/config";
import { buildChecks } from "./src/build-checks.ts";

export default defineConfig({
  site: "https://exochange.net",
  build: { inlineStylesheets: "never" },
  devToolbar: { enabled: false },
  integrations: [buildChecks()],
  vite: { plugins: [svelte()], build: { assetsInlineLimit: 0 }, worker: { format: "es" } },
});
