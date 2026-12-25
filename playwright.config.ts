import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { defineConfig, devices } from "@playwright/test";

process.env.EXOCHANGE_TEST_STATE ??= mkdtempSync(join(tmpdir(), "exochange-"));
const state = `--persist-to "${process.env.EXOCHANGE_TEST_STATE}"`;
const testBuild = "http://127.0.0.1:8933";
const sources = "http://127.0.0.1:8932";
const settings = [
  `YARAIFY_URL:${sources}/yaraify`,
  `CIRCL_URL:${sources}/circl`,
  "ABUSECH_AUTH_KEY:test",
];

const SPEED = "speed.spec.ts";

const privacyIn = (name: string, use: (typeof devices)["Desktop Safari"]) => ({
  name,
  use,
  testMatch: "privacy.spec.ts",
});

export default defineConfig({
  testDir: "tests/e2e",
  forbidOnly: Boolean(process.env.CI),
  fullyParallel: true,
  workers: 2,
  timeout: 25_000,
  reporter: "list",
  use: { baseURL: "http://127.0.0.1:8931" },
  projects: [
    { name: "chromium", use: devices["Desktop Chrome"], testIgnore: SPEED },
    privacyIn("webkit", devices["Desktop Safari"]),
    ...(process.env.CI ? [privacyIn("firefox", devices["Desktop Firefox"])] : []),
    {
      name: "speed",
      use: devices["Desktop Chrome"],
      testMatch: SPEED,
      dependencies: ["chromium", "webkit"],
    },
  ],
  webServer: [
    { command: "node tests/e2e/sources.ts", url: sources },
    {
      command: "node tests/e2e/scanner-site.ts 8933",
      url: testBuild,
      timeout: 180_000,
    },
    {
      command: [
        `wrangler d1 migrations apply exochange-counts --local ${state}`,
        `wrangler dev --ip 127.0.0.1 --port 8931 ${state} ${settings.map((setting) => `--var ${setting}`).join(" ")}`,
      ].join(" && "),
      url: "http://127.0.0.1:8931",
      env: { CI: "true", WRANGLER_SEND_METRICS: "false" },
    },
  ],
});
