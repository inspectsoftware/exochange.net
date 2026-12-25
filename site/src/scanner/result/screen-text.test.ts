import { describe, expect, test } from "vitest";
import { exactSize, sizeText, timeText } from "./file-words.ts";
import { exactText, nameText, screenCode, screenText } from "./screen-text.ts";

describe("text from a file", () => {
  test.each([
    ["an address", screenText("see https://panel.example/a"), "see hxxps://panel[.]example/a"],
    ["a hidden character", screenText("a\u202Eb"), "a[U+202E]b"],
    ["an exact name", exactText("setup.exe"), "setup.exe"],
    ["a name", nameText("kernel32.dll"), "kernel32.dll"],
    ["a name that ends like an address", nameText("setup.com"), "setup.com"],
    ["a name that holds an address", nameText("http://a.example/x"), "hxxp://a[.]example/x"],
    ["a name that is an address", nameText("45.9.148.3"), "45[.]9[.]148[.]3"],
    ["a long text", exactText("a".repeat(1_500), 10), "aaaaaaaaaa… (1,490 more characters)"],
    ["an indented line", screenCode("\tGet https://a.example"), "\tGet hxxps://a[.]example"],
  ])("shows %s", (_name, shown, expected) => {
    expect(shown).toBe(expected);
  });
});

describe("numbers", () => {
  test.each([
    [sizeText(1), "1 byte"],
    [sizeText(1_023), "1,023 bytes"],
    [sizeText(1_536), "1.5 kB"],
    [sizeText(5 * 1024 ** 3), "5 GB"],
    [exactSize(14_336), "14 kB (14,336 bytes)"],
    [timeText("2026-11-02T09:14:07Z"), "2026-11-02 09:14:07 UTC"],
    [timeText("not a time"), "not a time"],
  ])("%s", (shown, expected) => {
    expect(shown).toBe(expected);
  });
});
