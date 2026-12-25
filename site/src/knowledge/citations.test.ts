import { expect, test } from "vitest";
import { citeFrom, type Source } from "./citations.ts";

const source = (id: string): Source => ({
  id,
  title: `Title of ${id}`,
  publisher: "Publisher",
  url: `https://example.org/${id}`,
  kind: "vendor",
});
const cite = citeFrom([source("first"), source("second"), source("third")]);
const numbers = (ids: string[]) => cite(ids).map(({ number, anchor }) => [number, anchor]);

test("a claim cites its sources by their place in the source list", () => {
  expect(numbers(["third", "first"])).toEqual([
    [1, "source-first"],
    [3, "source-third"],
  ]);
});

test("a claim that names a source twice cites it once", () => {
  expect(numbers(["second", "second"])).toEqual([[2, "source-second"]]);
});
