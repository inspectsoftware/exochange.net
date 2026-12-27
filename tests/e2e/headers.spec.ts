import { readdirSync } from "node:fs";
import { expect, test } from "@playwright/test";

test.skip(({ browserName }) => browserName !== "chromium", "headers don't depend on the browser");

const files = readdirSync("site/dist", { recursive: true, withFileTypes: true })
  .filter((entry) => entry.isFile() && entry.name !== "_headers")
  .map((entry) =>
    `${entry.parentPath}/${entry.name}`.replaceAll("\\", "/").replace(/^.*site\/dist/, ""),
  );

const policy = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self'",
  "connect-src 'self'",
  "worker-src 'self'",
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types svelte-trusted-html scan-worker",
].join("; ");

const SHARED_PICTURE = '<meta property="og:image" content="https://exochange.net/share.png">';

const strictHeaders = {
  "content-security-policy": policy,
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "referrer-policy": "no-referrer",
  "strict-transport-security": "max-age=31536000",
  "x-content-type-options": "nosniff",
};

test("every file carries the strict headers", async ({ request }) => {
  expect(files.length).toBeGreaterThan(5);
  for (const path of [...files, "/", "/missing-page"]) {
    const headers = (await request.get(path)).headers();
    expect(headers, path).toMatchObject(strictHeaders);
  }
});

test("pages hold no inline scripts, inline styles or outside addresses", async ({ request }) => {
  for (const path of ["/", "/missing-page"]) {
    const html = await (await request.get(path)).text();
    expect(html).toContain(SHARED_PICTURE);
    expect(html.replace(SHARED_PICTURE, "")).not.toMatch(
      /<script(?![^>]*\bsrc=)|<style|\sstyle=|\son\w+=|https?:\/\//,
    );
  }
});

test("the API refuses other sites and sets its own headers", async ({ request }) => {
  const response = await request.post("/api/lookup", {
    data: { hash: "a".repeat(64) },
    headers: { "sec-fetch-site": "cross-site" },
  });
  expect(response.status()).toBe(403);
  expect(response.headers()["content-security-policy"]).toContain("default-src 'none'");
  expect(response.headers()["cache-control"]).toBe("no-store");
});
