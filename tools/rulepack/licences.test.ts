import { describe, expect, test } from "vitest";
import { isLicenceText, licenceNamed, licenceOfNotice } from "./licences.ts";
import { bsdLicence, mitLicence } from "./samples.ts";

const thirdClause =
  "3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software.";

describe("isLicenceText", () => {
  test("recognises a licence, also inside comment marks", () => {
    expect(isLicenceText("MIT", mitLicence)).toBe(true);
    const comment = bsdLicence.split("\n").map((line) => `// ${line}`);
    expect(isLicenceText("BSD-2-Clause", comment.join("\n"))).toBe(true);
  });

  test("refuses another licence and one with an extra condition", () => {
    expect(isLicenceText("GPL-3.0", mitLicence)).toBe(false);
    expect(isLicenceText("BSD-2-Clause", `${bsdLicence}\n${thirdClause}`)).toBe(false);
  });
});

describe("licenceNamed", () => {
  test.each([
    [
      "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE",
      "DRL-1.1",
    ],
    ["BSD 2-Clause", "BSD-2-Clause"],
    ["MIT", "MIT"],
    ["https://github.com/kevoreilly/CAPEv2/blob/master/LICENSE", "GPL-3.0"],
  ])("reads %s", (name, licence) => {
    expect(licenceNamed(name)).toBe(licence);
  });

  test.each([
    "https://creativecommons.org/licenses/by-nc/4.0/",
    "CC BY 4.0",
    "BSD 3-Clause",
    "GPL",
    "MIT with extra terms",
    "",
  ])("refuses %j", (name) => {
    expect(licenceNamed(name)).toBeUndefined();
  });
});

describe("licenceOfNotice", () => {
  test("reads the licence line or the quoted licence of a comment", () => {
    expect(
      licenceOfNotice("/*\n   Author: A\n   License: Detetction Rule License 1.1 (x)\n*/"),
    ).toBe("DRL-1.1");
    expect(licenceOfNotice(`/*\n${mitLicence}\n*/`)).toBe("MIT");
  });

  test("refuses a notice it doesn't know", () => {
    expect(licenceOfNotice("/* License: https://creativecommons.org/licenses/by-nc/4.0/ */")).toBe(
      undefined,
    );
    expect(licenceOfNotice("// Copyright someone. All rights reserved.")).toBeUndefined();
  });
});
