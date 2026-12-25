import type { EngineParts } from "../engine/interface.ts";
import { deferred } from "./deferred.ts";
import { DEPTH_LIMIT_BYTES, depthLimit, thisDevice } from "./depth-limit.ts";
import { hashInBrowser } from "./digest.ts";
import { engineFiles } from "./engine-files.ts";
import { type LoadedEngine, loadEngine } from "./load-engine.ts";
import { type PageMessage, workerMessage } from "./messages.ts";
import workerUrl from "./scan.worker.ts?worker&url";
import { type Problem, ScanError, sizeProblem } from "./scan-problem.ts";
import { newScan, type Scan, stoppedBy, withNews } from "./scan-state.ts";

type Scanner = {
  worker: Worker;
  crashed: Promise<never>;
  hasEngine: boolean;
  hasAnswered: boolean;
};

const LOADING_LIMIT_MS = 60_000;
const SCAN_LIMIT_MS = 60_000;

const workerPolicy = window.trustedTypes?.createPolicy("scan-worker", {
  createScriptURL(url) {
    if (url !== workerUrl) throw new TypeError("unexpected worker");
    return url;
  },
});

function startScanner(): Scanner {
  const url = (workerPolicy?.createScriptURL(workerUrl) ?? workerUrl) as string;
  const worker = new Worker(url, { type: "module" });
  const { promise: crashed, reject } = deferred<never>();
  crashed.catch(() => {});
  const scanner: Scanner = { worker, crashed, hasEngine: false, hasAnswered: false };
  const crash = () => reject(new ScanError(scanner.hasAnswered ? "failed" : "engine-not-loaded"));
  worker.onerror = crash;
  worker.onmessageerror = crash;
  return scanner;
}

let spare: Scanner | undefined;
let engine: Promise<LoadedEngine> | undefined;

function spareScanner(): Scanner {
  if (spare) return spare;
  const scanner = startScanner();
  spare = scanner;
  scanner.crashed.catch(() => {
    if (spare === scanner) spare = undefined;
  });
  return scanner;
}

function takeScanner(): Scanner {
  const scanner = spareScanner();
  spare = undefined;
  return scanner;
}

const post = ({ worker }: Scanner, message: PageMessage) => worker.postMessage(message);

function giveEngine(scanner: Scanner, parts: EngineParts) {
  if (scanner.hasEngine) return;
  scanner.hasEngine = true;
  post(scanner, { kind: "engine", parts });
}

function engineOnce(): Promise<LoadedEngine> {
  engine ??= loadEngine(engineFiles).then((loaded) => {
    if ("problem" in loaded) engine = undefined;
    return loaded;
  });
  return engine;
}

export function prepareScanner(): void {
  try {
    spareScanner();
  } catch (error) {
    console.error(error);
  }
}

export async function prepareEngine(): Promise<void> {
  prepareScanner();
  const scanner = spare;
  const loaded = await engineOnce();
  if ("parts" in loaded && scanner && scanner === spare) giveEngine(scanner, loaded.parts);
}

function problemOf(error: unknown): Problem {
  if (error instanceof ScanError) return error.problem;
  console.error(error);
  return "failed";
}

async function hashedOnThisPage(file: File, scan: Scan): Promise<Scan> {
  if (scan.hashes || file.size > DEPTH_LIMIT_BYTES.computer) return scan;
  const hashes = await hashInBrowser(new Uint8Array(await file.arrayBuffer()));
  return { ...scan, hashes, hashesComplete: true, fractionRead: 1 };
}

export async function scanFile(
  file: File,
  signal: AbortSignal,
  onChange: (scan: Scan) => void,
): Promise<Scan> {
  signal.throwIfAborted();
  const refusal = sizeProblem(file.size);
  const lookInside = file.size <= depthLimit(thisDevice());
  let scan = newScan(lookInside);
  if (refusal) return stoppedBy(scan, refusal);

  const hashed = deferred<void>();
  const reported = deferred<void>();
  const interrupted = deferred<never>();

  let over = false;
  const update = (next: Scan) => {
    if (over) return;
    scan = next;
    onChange(scan);
  };

  const readNews = ({ data }: MessageEvent<unknown>) => {
    try {
      const message = workerMessage.parse(data);
      if (message.kind === "failed") throw new ScanError(message.problem);
      update(withNews(scan, message));
      if (message.kind === "hashes" && message.complete) hashed.resolve();
      if (message.kind === "report" && message.final) reported.resolve();
    } catch (error) {
      interrupted.reject(error);
    }
  };
  const stop = () => interrupted.reject(signal.reason);
  signal.addEventListener("abort", stop, { once: true });
  let watchdog: ReturnType<typeof setTimeout> | undefined;
  const allow = (milliseconds: number, problem: Problem) => {
    if (over) return;
    clearTimeout(watchdog);
    watchdog = setTimeout(() => interrupted.reject(new ScanError(problem)), milliseconds);
  };

  async function run(scanner: Scanner): Promise<Problem | undefined> {
    scanner.worker.onmessage = (event) => {
      scanner.hasAnswered = true;
      readNews(event);
    };
    post(scanner, { kind: "file", file, lookInside });
    if (!lookInside) {
      allow(SCAN_LIMIT_MS, "timed-out");
      await hashed.promise;
      return "too-big-to-look-inside";
    }
    allow(LOADING_LIMIT_MS, "still-loading");
    const loaded = await engineOnce();
    allow(SCAN_LIMIT_MS, "timed-out");
    if ("problem" in loaded) {
      update({ ...scan, engine: "missing" });
      await hashed.promise;
      return loaded.problem;
    }
    update({ ...scan, engine: "ready" });
    giveEngine(scanner, loaded.parts);
    await reported.promise;
    return undefined;
  }

  update(scan);
  let scanner: Scanner | undefined;
  try {
    scanner = takeScanner();
    const problem = await Promise.race([run(scanner), scanner.crashed, interrupted.promise]);
    return problem ? stoppedBy(scan, problem) : scan;
  } catch (error) {
    signal.throwIfAborted();
    const problem = scanner ? problemOf(error) : "engine-not-loaded";
    if (problem === "engine-not-loaded") {
      update(await hashedOnThisPage(file, { ...scan, engine: "missing" }).catch(() => scan));
      signal.throwIfAborted();
    }
    return stoppedBy(scan, problem);
  } finally {
    over = true;
    clearTimeout(watchdog);
    signal.removeEventListener("abort", stop);
    scanner?.worker.terminate();
  }
}
