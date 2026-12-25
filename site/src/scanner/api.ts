import {
  type CountRequest,
  type LookupResponse,
  lookupResponse,
} from "../../../shared/contract.ts";

export type LookupOutcome = LookupResponse | "busy" | "unavailable" | "skipped";

const TIME_LIMIT_MS = 10_000;

const post = (path: string, body: unknown, signal: AbortSignal) =>
  fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    credentials: "omit",
    signal,
  });

async function withinTimeLimit<Answer>(
  stopped: AbortSignal,
  ask: (signal: AbortSignal) => Promise<Answer>,
): Promise<Answer> {
  const request = new AbortController();
  const stop = () => request.abort();
  const timer = setTimeout(stop, TIME_LIMIT_MS);
  stopped.addEventListener("abort", stop);
  if (stopped.aborted) stop();
  try {
    return await ask(request.signal);
  } finally {
    clearTimeout(timer);
    stopped.removeEventListener("abort", stop);
  }
}

export async function lookUpHash(hash: string, signal: AbortSignal): Promise<LookupOutcome> {
  try {
    return await withinTimeLimit(signal, async (limited) => {
      const response = await post("/api/lookup", { hash }, limited);
      if (response.status === 429) return "busy";
      if (!response.ok) return "unavailable";
      return lookupResponse.parse(await response.json());
    });
  } catch {
    return "unavailable";
  }
}

export function countScan(count: CountRequest): void {
  post("/api/count", count, AbortSignal.timeout(TIME_LIMIT_MS)).catch(() => {});
}
