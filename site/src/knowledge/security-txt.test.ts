import { expect, test } from "vitest";
import { securityTxt } from "./security-txt.ts";

test("security.txt names the contact and expires within a year of the build", () => {
  const text = securityTxt("security@example.org", new Date("2026-12-22T00:00:00Z"));
  expect(text).toContain("Contact: mailto:security@example.org\n");
  expect(text).toContain("Expires: 2027-06-20T00:00:00.000Z\n");
});
