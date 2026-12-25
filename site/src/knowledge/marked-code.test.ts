import { expect, test } from "vitest";
import { partsOf } from "./marked-code.ts";

test("marked words are code and the rest is text", () => {
  expect(partsOf("`a.exe` starts `b.exe`.")).toEqual([
    { text: "a.exe", isCode: true },
    { text: " starts ", isCode: false },
    { text: "b.exe", isCode: true },
    { text: ".", isCode: false },
  ]);
});

test("a claim without marks is one piece of text", () => {
  expect(partsOf("It steals <b>passwords</b>.")).toEqual([
    { text: "It steals <b>passwords</b>.", isCode: false },
  ]);
});
