import { defineConfig } from "vitest/config";

export default defineConfig({
  test: { include: ["{api,site,shared,tools}/**/*.test.ts"], exclude: ["**/node_modules/**"] },
});
