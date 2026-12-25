import { createHash } from "node:crypto";
import { afterEach, describe, expect, test, vi } from "vitest";
import type { EngineFiles } from "./engine-files.ts";
import { loadEngine } from "./load-engine.ts";

const contents = {
  program: Uint8Array.of(0, 0x61, 0x73, 0x6d, 1, 0, 0, 0),
  pack: Uint8Array.of(1, 2, 3),
  catalog: Uint8Array.of(123, 125),
};
type Name = keyof typeof contents;
const names = Object.keys(contents) as Name[];

const listed = (name: Name, bytes: Uint8Array = contents[name]) => ({
  url: `/${name}`,
  size: bytes.byteLength,
  sha256: createHash("sha256").update(bytes).digest("hex"),
});
const files: EngineFiles = {
  program: listed("program"),
  pack: listed("pack"),
  catalog: listed("catalog"),
};

type Answer = () => Response;
const good =
  (name: Name): Answer =>
  () =>
    new Response(contents[name].slice());
const altered: Answer = () => new Response(Uint8Array.of(9, 9, 9));
const missing: Answer = () => new Response("", { status: 404 });
const offline: Answer = () => {
  throw new TypeError("Failed to fetch");
};

function serve(answers: Partial<Record<Name, Answer[]>> = {}) {
  const queues = new Map(names.map((name) => [`/${name}`, [...(answers[name] ?? [])]]));
  const fetching = vi.fn(async (url: string, _options: RequestInit) => {
    const next = queues.get(url)?.shift() ?? good(url.slice(1) as Name);
    return next();
  });
  vi.stubGlobal("fetch", fetching);
  return fetching;
}

afterEach(() => vi.unstubAllGlobals());

describe("loadEngine", () => {
  test("returns a compiled program with its rules and catalog", async () => {
    serve();
    expect(await loadEngine(files)).toEqual({
      parts: {
        program: expect.any(WebAssembly.Module),
        pack: contents.pack,
        catalog: contents.catalog,
      },
    });
  });

  test.each([
    ["altered", altered],
    ["missing", missing],
    ["unreachable", offline],
  ])("fetches a file that is %s once more, past the cache", async (_name, bad) => {
    const fetching = serve({ pack: [bad] });
    expect(await loadEngine(files)).toHaveProperty("parts");
    const caches = fetching.mock.calls
      .filter(([url]) => url === "/pack")
      .map(([, options]) => options.cache);
    expect(caches).toEqual(["default", "reload"]);
  });

  test.each(names)("gives up when %s is altered twice", async (name) => {
    const fetching = serve({ [name]: [altered, altered] });
    expect(await loadEngine(files)).toEqual({ problem: "engine-not-loaded" });
    expect(fetching.mock.calls.filter(([url]) => url === `/${name}`)).toHaveLength(2);
  });

  test("reports a build without an engine", async () => {
    const fetching = serve();
    expect(await loadEngine(undefined)).toEqual({ problem: "engine-not-loaded" });
    expect(fetching).not.toHaveBeenCalled();
  });

  test("blames the browser when WebAssembly is missing", async () => {
    vi.stubGlobal("WebAssembly", undefined);
    expect(await loadEngine(files)).toEqual({ problem: "unsupported" });
  });

  test("blames the browser when it won't compile a program that arrived intact", async () => {
    const newer = Uint8Array.of(0, 0x61, 0x73, 0x6d, 9, 0, 0, 0);
    serve({ program: [() => new Response(newer.slice())] });
    const newerFiles = { ...files, program: listed("program", newer) };
    expect(await loadEngine(newerFiles)).toEqual({ problem: "unsupported" });
  });
});
