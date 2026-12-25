import * as z from "zod/mini";
import type { EngineParts } from "../engine/interface.ts";

const hex = z.string().check(z.regex(/^[0-9a-f]{32,64}$/));
const hashes = z.object({ md5: z.optional(hex), sha1: hex, sha256: hex });

export const workerMessage = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("progress"), fraction: z.number() }),
  z.object({ kind: z.literal("hashes"), hashes, complete: z.boolean() }),
  z.object({ kind: z.literal("report"), json: z.string(), final: z.boolean() }),
  z.object({
    kind: z.literal("failed"),
    problem: z.enum(["unreadable", "unsupported", "engine-not-loaded", "failed"]),
  }),
]);

export type Hashes = z.infer<typeof hashes>;
export type WorkerMessage = z.infer<typeof workerMessage>;
export type WorkerProblem = Extract<WorkerMessage, { kind: "failed" }>["problem"];

export type PageMessage =
  { kind: "file"; file: File; lookInside: boolean } | { kind: "engine"; parts: EngineParts };
