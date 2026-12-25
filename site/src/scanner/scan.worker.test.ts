import { afterEach, describe, expect, test, vi } from "vitest";
import type { EngineParts } from "../engine/interface.ts";
import type { PageMessage } from "./messages.ts";

type Listener = (event: { data: PageMessage }) => void;

afterEach(() => {
  vi.doUnmock("./engine-module.ts");
  vi.unstubAllGlobals();
  vi.resetModules();
});

async function answersTo(...messages: PageMessage[]): Promise<unknown[]> {
  const answers: unknown[] = [];
  const { promise, resolve } = Promise.withResolvers<unknown[]>();
  const postMessage = (answer: { kind: string; final?: boolean }) => {
    answers.push(answer);
    if (answer.kind === "failed" || answer.final) resolve(answers);
  };
  const scope: { postMessage: typeof postMessage; onmessage?: Listener } = { postMessage };
  vi.stubGlobal("self", scope);
  vi.spyOn(console, "error").mockImplementation(() => {});
  await import("./scan.worker.ts");
  for (const data of messages) scope.onmessage?.({ data });
  return promise;
}

function fileThatFails(error: Error): File {
  const file = new File(["x"], "setup.exe");
  const fail = () => Promise.reject(error);
  const piece = Object.assign(new Blob(["x"]), { arrayBuffer: fail });
  return Object.assign(file, { arrayBuffer: fail, slice: () => piece });
}

const gone = new DOMException("the file is gone", "NotReadableError");

test.each([
  ["a file that is gone", gone, true, "unreadable"],
  ["a big file that is gone", gone, false, "unreadable"],
  ["a mistake of our own", new TypeError("broken"), true, "failed"],
])("%s is reported", async (_name, error, lookInside, problem) => {
  const answers = await answersTo({ kind: "file", file: fileThatFails(error), lookInside });
  expect(answers).toEqual([{ kind: "failed", problem }]);
  expect(vi.mocked(console.error).mock.calls).toHaveLength(problem === "failed" ? 1 : 0);
});

describe("an engine that doesn't start", () => {
  const parts: EngineParts = {
    program: new WebAssembly.Module(Uint8Array.of(0, 0x61, 0x73, 0x6d, 1, 0, 0, 0)),
    pack: new Uint8Array(),
    catalog: new Uint8Array(),
  };
  const engineThat = (start: () => Promise<void>) =>
    vi.doMock("./engine-module.ts", () => ({ engineModule: { default: start, Engine: class {} } }));

  test.each([
    ["is broken", new TypeError("bad rule pack"), "engine-not-loaded"],
    ["the browser refuses", new WebAssembly.CompileError("blocked"), "unsupported"],
  ])("because it %s isn't the file's fault", async (_name, error, problem) => {
    engineThat(() => Promise.reject(error));
    const file = new File(["x"], "setup.exe");
    const answers = await answersTo(
      { kind: "file", file, lookInside: true },
      { kind: "engine", parts },
    );
    expect(answers).toContainEqual(expect.objectContaining({ kind: "hashes", complete: true }));
    expect(answers.at(-1)).toEqual({ kind: "failed", problem });
  });
});
