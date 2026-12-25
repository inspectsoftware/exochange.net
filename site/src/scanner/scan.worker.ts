import type { Engine, EngineParts } from "../engine/interface.ts";
import { deferred } from "./deferred.ts";
import { hashInBrowser } from "./digest.ts";
import { engineModule } from "./engine-module.ts";
import { hashInPieces, md5Of } from "./hash-file.ts";
import type { Hashes, PageMessage, WorkerMessage, WorkerProblem } from "./messages.ts";

class EngineNotStarted extends Error {}

const engineArrival = deferred<EngineParts>();
let startedEngine: Promise<Engine> | undefined;
let scanning = false;

const send = (message: WorkerMessage) => self.postMessage(message);

const isBlocked = (error: unknown) =>
  typeof WebAssembly === "undefined" || error instanceof WebAssembly.CompileError;

function problemOf(error: unknown): WorkerProblem {
  if (error instanceof DOMException) return "unreadable";
  if (isBlocked(error)) return "unsupported";
  if (error instanceof EngineNotStarted) {
    if (isBlocked(error.cause)) return "unsupported";
    console.error(error.cause);
    return "engine-not-loaded";
  }
  console.error(error);
  return "failed";
}

async function startEngine(): Promise<Engine> {
  const { program, pack, catalog } = await engineArrival.promise;
  if (!engineModule) throw new Error("this build has no engine");
  await engineModule.default({ module_or_path: program });
  return new engineModule.Engine(pack, catalog);
}

function readyEngine(): Promise<Engine> {
  startedEngine ??= startEngine().catch((cause: unknown) => {
    throw new EngineNotStarted("the engine didn't start", { cause });
  });
  return startedEngine;
}

async function analyze(name: string, bytes: Uint8Array, hashes: Hashes) {
  const engine = await readyEngine();
  const json = engine.analyze(name, bytes, JSON.stringify(hashes), (stage) =>
    send({ kind: "report", json: stage, final: false }),
  );
  send({ kind: "report", json, final: true });
}

async function scan(file: File, lookInside: boolean) {
  if (!lookInside) {
    const hashes = await hashInPieces(file, (fraction) => send({ kind: "progress", fraction }));
    send({ kind: "hashes", hashes, complete: true });
    return;
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const fingerprint = await hashInBrowser(bytes);
  send({ kind: "hashes", hashes: fingerprint, complete: false });
  const md5 = await md5Of(bytes).catch(() => undefined);
  const hashes = { ...fingerprint, ...(md5 && { md5 }) };
  send({ kind: "hashes", hashes, complete: true });
  await analyze(file.name, bytes, hashes);
}

self.onmessage = ({ data }: MessageEvent<PageMessage>) => {
  if (data.kind === "engine") {
    engineArrival.resolve(data.parts);
    if (!scanning) readyEngine().catch(() => {});
    return;
  }
  scanning = true;
  scan(data.file, data.lookInside).catch((error) =>
    send({ kind: "failed", problem: problemOf(error) }),
  );
};
