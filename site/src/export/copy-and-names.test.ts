import { describe, expect, test } from "vitest";
import { emptyReport, scenarios } from "../../../tests/sample-exports.ts";
import { downloadName } from "./download-name.ts";
import { indicatorsAsText } from "./indicators-text.ts";

describe("downloadName", () => {
  test.each([
    ["json", "exochange-0123456789abcdef.json"],
    ["stix", "exochange-0123456789abcdef.stix.json"],
  ] as const)("names a %s file after its fingerprint only", (format, name) => {
    expect(downloadName(scenarios["hostile text"].report, format)).toBe(name);
  });
});

describe("indicatorsAsText", () => {
  test("lists each value once, web addresses first, defanged", () => {
    expect(indicatorsAsText(scenarios["malicious, one family"].report).split("\n")).toEqual([
      "hxxp://45[.]9[.]148[.]3:8080/gate.php?id=1",
      "blade-govern[.]sbs",
      "45[.]9[.]148[.]3",
      "2001[:]DB8[:]0[:]0[:][:]1",
      "drop[@]evil[.]example",
      String.raw`C:\Users\Public\a.exe`,
      "dropper.exe",
      "%APPDATA%\\Stealer\\",
      String.raw`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
      "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
    ]);
  });

  test("gives real values only when asked", () => {
    const { report } = scenarios["malicious, one family"];
    expect(indicatorsAsText(report, "live")).toContain("http://45.9.148.3:8080/gate.php?id=1");
  });

  test("a value can't add lines or hide characters", () => {
    const indicators = [{ kind: "file-path", value: "a\nhttp://evil.example\u202E" }] as const;
    expect(indicatorsAsText({ indicators: [...indicators] })).toBe(
      "a[U+000A]hxxp://evil[.]example[U+202E]",
    );
  });

  test("is empty without indicators", () => {
    expect(indicatorsAsText(emptyReport)).toBe("");
  });
});
