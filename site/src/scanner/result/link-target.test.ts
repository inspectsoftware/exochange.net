import { expect, test } from "vitest";
import { isSafeTarget } from "./link-target.ts";

test.each([
  ["https://example.org/a", true],
  ["/guides/ransomware/", true],
  ["https://site.test/a", true],
  ["//evil.example/a", false],
  ["/\\evil.example/a", false],
  ["\\\\evil.example/a", false],
  ["/\t/evil.example/a", false],
  ["https://example.org@evil.example/", false],
  ["https://user:secret@evil.example/", false],
  ["http://evil.example/", false],
  ["javascript:alert(1)", false],
  ["data:text/html,x", false],
  ["blob:https://site.test/1", false],
  ["https://", false],
])("%j can become a link: %s", (href, safe) => {
  expect(isSafeTarget(href, "https://site.test")).toBe(safe);
});
