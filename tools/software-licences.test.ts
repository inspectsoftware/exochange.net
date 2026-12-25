import { expect, test } from "vitest";
import { licenceDocument, reachableFrom } from "./software-licences.ts";

const node = (id: string, ...deps: [string, string | null][]) => ({
  id,
  deps: deps.map(([pkg, kind]) => ({ pkg, dep_kinds: [{ kind }] })),
});

test("only packages the engine needs at run time are credited", () => {
  const nodes = [
    node("engine", ["a", null], ["b", "dev"]),
    node("a", ["c", null]),
    node("b"),
    node("c", ["a", null]),
  ];
  expect(reachableFrom("engine", { packages: [], resolve: { nodes } })).toEqual(
    new Set(["engine", "a", "c"]),
  );
});

test("packages with the same license text share one copy", () => {
  const document = licenceDocument([
    { name: "two", version: "2.0.0", licence: "MIT", texts: ["Same text\r\n"] },
    { name: "one", version: "1.0.0", licence: "MIT", texts: ["Same text", "Other text"] },
  ]);
  expect(document.match(/Same text/g)).toHaveLength(1);
  expect(document).toContain("one 1.0.0 (MIT)\ntwo 2.0.0 (MIT)");
});
