import { expect, test } from "vitest";
import { visibleName, visibleText } from "./file-name.ts";

test.each([
  ["setup.exe", "setup.exe"],
  ["résumé 日本語.pdf", "résumé 日本語.pdf"],
  ["invoice\u202Efdp.exe", "invoice[U+202E]fdp.exe"],
  ["a\u200Bb\nc", "a[U+200B]b[U+000A]c"],
  ["<img src=x>", "<img src=x>"],
  ["invoice.pdf\u3164.exe", "invoice.pdf[U+3164].exe"],
  ["a\uffa0\u115f\u1160b", "a[U+FFA0][U+115F][U+1160]b"],
  ["a\u2800b", "a[U+2800]b"],
  ["a\u034fb\u17b4c\u180bd", "a[U+034F]b[U+17B4]c[U+180B]d"],
  ["invoice\ufe0f.pdf", "invoice[U+FE0F].pdf"],
  ["r\u00e9sum\u00e9\u200d.pdf", "r\u00e9sum\u00e9[U+200D].pdf"],
  ["invoice.pdf\u200d.exe", "invoice.pdf[U+200D].exe"],
  ["tag\u{e0041}.exe", "tag[U+E0041].exe"],
  [`invoice.pdf${"\u00a0".repeat(40)}.exe`, "invoice.pdf[40 blank characters].exe"],
  [`invoice.pdf${"\u2003 ".repeat(10)}.exe`, "invoice.pdf[20 blank characters].exe"],
  [`invoice.pdf${"\u3164".repeat(12)}.exe`, "invoice.pdf[12 blank characters].exe"],
  [`invoice.pdf${"\u3000".repeat(8)}.exe`, "invoice.pdf[8 blank characters].exe"],
])("shows hidden characters in %j", (name, visible) => {
  expect(visibleName(name)).toBe(visible);
});

test.each([
  ["Persian", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645.pdf"],
  ["Hindi", "\u0915\u094d\u200d\u0937.pdf"],
  ["a family of emoji", "\u{1f468}\u200d\u{1f469}\u200d\u{1f467}.jpg"],
  ["an emoji with a skin color", "\u{1f469}\u{1f3fd}\u200d\u{1f4bb}.jpg"],
  ["a heart", "\u2764\ufe0f.jpg"],
  ["a key cap", "1\ufe0f\u20e3.jpg"],
  ["a Japanese name variant", "\u845b\u{e0100}.pdf"],
  ["Mongolian", "\u182d\u180b.pdf"],
  ["ordinary spaces", "my  tax   report 2026.pdf"],
])("%s stays readable", (_what, name) => {
  expect(visibleName(name)).toBe(name);
});

test("the indentation of code isn't a trick", () => {
  expect(visibleText(`${" ".repeat(12)}Shell`)).toBe(`${" ".repeat(12)}Shell`);
});
