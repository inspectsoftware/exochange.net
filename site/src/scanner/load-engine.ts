import type { EngineParts } from "../engine/interface.ts";
import { digestHex } from "./digest.ts";
import type { EngineFile, EngineFiles } from "./engine-files.ts";

export type LoadedEngine =
  { parts: EngineParts } | { problem: "unsupported" | "engine-not-loaded" };

type Bytes = Uint8Array<ArrayBuffer>;

async function download({ url, sha256, size }: EngineFile, cache: RequestCache): Promise<Bytes> {
  const response = await fetch(url, { cache, credentials: "omit" });
  if (!response.ok) throw new Error(`${url} answered ${response.status}`);
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.byteLength !== size || (await digestHex("SHA-256", bytes)) !== sha256) {
    throw new Error(`${url} isn't the file this page was built with`);
  }
  return bytes;
}

const downloadWithRetry = (file: EngineFile): Promise<Bytes> =>
  download(file, "default").catch(() => download(file, "reload"));

const compile = (program: Bytes) => WebAssembly.compile(program).catch(() => undefined);

export async function loadEngine(files: EngineFiles | undefined): Promise<LoadedEngine> {
  if (typeof WebAssembly === "undefined") return { problem: "unsupported" };
  if (!files) return { problem: "engine-not-loaded" };
  try {
    const [program, pack, catalog] = await Promise.all([
      downloadWithRetry(files.program).then(compile),
      downloadWithRetry(files.pack),
      downloadWithRetry(files.catalog),
    ]);
    return program ? { parts: { program, pack, catalog } } : { problem: "unsupported" };
  } catch {
    return { problem: "engine-not-loaded" };
  }
}
