import { describe, expect, test } from "vitest";
import { table } from "./table.ts";

type Entry = { place: number; encoding: "ascii" | "utf16"; text: string };

const entries: Entry[] = [
  { place: 0, encoding: "ascii", text: "Hello" },
  { place: 8, encoding: "utf16", text: "https://panel.example/api" },
  { place: 60, encoding: "ascii", text: "HELLO again" },
  { place: 90, encoding: "ascii", text: "see hxxps://other[.]example" },
];
const strings = table<Entry>(
  "Strings",
  entries,
  [
    ["Offset", ({ place }) => String(place)],
    ["Text", ({ text }) => text],
  ],
  {
    search: { label: "Search strings", text: ({ text }) => text },
    filter: {
      label: "Encoding",
      choices: { "UTF-16": ({ encoding }) => encoding === "utf16" },
    },
  },
);
const placesOf = (query: string, choice = "") =>
  strings
    .find(query, choice)
    .page(0, 10)
    .map(([place]) => place);

describe("table", () => {
  test.each([
    ["nothing", "", "", ["0", "8", "60", "90"]],
    ["words in any case", " hello ", "", ["0", "60"]],
    ["an address as it is shown", "hxxps://panel[.]example", "", ["8"]],
    ["an address as it is written", "https://panel.example", "", ["8"]],
    ["an address the file itself writes defanged", "hxxps://other[.]example", "", ["90"]],
    ["the plain form of an address the file writes defanged", "https://other.example", "", ["90"]],
    ["a filter", "", "UTF-16", ["8"]],
    ["a filter and words", "hello", "UTF-16", []],
  ])("searches for %s", (_name, query, choice, places) => {
    expect(placesOf(query, choice)).toEqual(places);
    expect(strings.find(query, choice).total).toBe(places.length);
  });

  test("copies the rows that a search leaves, with a line for the headings", () => {
    expect(strings.asText("hello", "")).toBe("Offset\tText\n0\tHello\n60\tHELLO again");
    expect(strings.asText("", "UTF-16")).toBe("Offset\tText\n8\thxxps://panel[.]example/api");
  });

  test.each([
    ["a formula", "=cmd|' /c calc'!A1", "'=cmd|' /c calc'!A1"],
    ["a tab and a line break", "a\tb\nc", "a[U+0009]b[U+000A]c"],
    ["a text longer than the page shows", "x".repeat(3_000), "x".repeat(3_000)],
  ])("%s can't change the copied table", (_name, text, copied) => {
    expect(table("One", [text], [["Text", (row) => row]]).asText("", "")).toBe(`Text\n${copied}`);
  });

  test("builds only the cells of the page asked for", () => {
    const built: number[] = [];
    const numbers = Array.from({ length: 20_000 }, (_, index) => index);
    const long = table<number>("Numbers", numbers, [
      [
        "Number",
        (number) => {
          built.push(number);
          return String(number);
        },
      ],
    ]);
    expect(long.find("", "").page(200, 3)).toEqual([["200"], ["201"], ["202"]]);
    expect(built).toEqual([200, 201, 202]);
  });
});
