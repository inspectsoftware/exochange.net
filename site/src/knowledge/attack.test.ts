import { expect, test } from "vitest";
import { techniqueUrl } from "./attack.ts";

test.each([
  ["T1055", "https://attack.mitre.org/techniques/T1055/"],
  ["T1055.001", "https://attack.mitre.org/techniques/T1055/001/"],
])("%s is at %s", (id, url) => {
  expect(techniqueUrl(id)).toBe(url);
});
