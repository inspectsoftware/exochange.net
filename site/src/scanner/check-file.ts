import { type LookupOutcome, lookUpHash } from "./api.ts";
import type { LookupProgress } from "./progress-steps.ts";
import { scanFile } from "./scan-file.ts";
import type { Scan } from "./scan-state.ts";

type Watcher = {
  offline: boolean;
  signal: AbortSignal;
  onProgress: (scan: Scan, lookup: LookupProgress) => void;
};

export async function checkFile(
  file: File,
  { offline, signal, onProgress }: Watcher,
): Promise<{ scan: Scan; lookup: LookupOutcome }> {
  let progress: LookupProgress = offline ? "switched-off" : "waiting";
  let answer: Promise<LookupOutcome> | undefined;

  async function ask(hash: string, latest: () => Scan): Promise<LookupOutcome> {
    progress = "asking";
    const lookup = await lookUpHash(hash, signal);
    progress = "answered";
    onProgress(latest(), progress);
    return lookup;
  }

  let current: Scan | undefined;
  const scan = await scanFile(file, signal, (next) => {
    current = next;
    if (next.hashes && !offline) answer ??= ask(next.hashes.sha256, () => current ?? next);
    onProgress(next, progress);
  });
  return { scan, lookup: offline ? "skipped" : ((await answer) ?? "unavailable") };
}
