import * as z from "zod/mini";
import {
  type CirclAnswer,
  type HashKind,
  hashKindOf,
  LONGEST_LISTED_TEXT,
  type LookupResponse,
  type YaraifyAnswer,
} from "../../shared/contract.ts";

export type Upstreams = {
  YARAIFY_URL: string;
  CIRCL_URL: string;
  ABUSECH_AUTH_KEY?: string;
};

export type Fetcher = (url: string, init: RequestInit) => Promise<Response>;

const TIME_LIMIT_MS = 4_000;
const SIZE_LIMIT_BYTES = 2_000_000;
const NAME_LIMIT = 2_000;
const PUBLIC_SHARING_LEVELS = new Set(["WHITE", "CLEAR"]);
const circlFields = { md5: "MD5", sha1: "SHA-1", sha256: "SHA-256" } as const satisfies Record<
  HashKind,
  string
>;

const unavailable = { status: "unavailable" } as const;
const notListed = { status: "not-listed" } as const;
const disabled = { status: "disabled" } as const;

const shortText = z.pipe(
  z.string(),
  z.transform((text) => text.slice(0, LONGEST_LISTED_TEXT).toWellFormed()),
);

const yaraifyRule = z.object({ rule_name: shortText, tlp: z.string() });

const yaraifyTask = z
  .object({
    clamav_results: z.nullish(z.array(shortText)),
    static_results: z.nullish(z.array(yaraifyRule)),
    unpack_results: z.nullish(
      z.array(z.object({ unpacked_yara_matches: z.nullish(z.array(yaraifyRule)) })),
    ),
  })
  .check(z.refine((task) => Object.keys(task).length > 0));

const yaraifyReply = z.object({
  query_status: z.string(),
  data: z.nullish(z.object({ tasks: z.array(yaraifyTask) })),
});

const circlReply = z.object({
  MD5: z.nullish(z.string()),
  "SHA-1": z.nullish(z.string()),
  "SHA-256": z.nullish(z.string()),
  FileName: z.nullish(shortText),
  source: z.nullish(shortText),
  "hashlookup:trust": z.nullish(z.number()),
});

async function readJson(response: Response): Promise<unknown> {
  if (!response.body) throw new Error("empty reply");
  const decoder = new TextDecoder();
  let size = 0;
  let text = "";
  for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.byteLength;
    if (size > SIZE_LIMIT_BYTES) throw new Error("reply too large");
    text += decoder.decode(chunk, { stream: true });
  }
  return JSON.parse(text + decoder.decode());
}

const unique = (names: string[]) => [...new Set(names)].slice(0, NAME_LIMIT);

async function askYaraify(
  hash: string,
  upstreams: Upstreams,
  fetcher: Fetcher,
): Promise<YaraifyAnswer> {
  if (!upstreams.ABUSECH_AUTH_KEY) return disabled;
  const response = await fetcher(upstreams.YARAIFY_URL, {
    method: "POST",
    headers: { "content-type": "application/json", "auth-key": upstreams.ABUSECH_AUTH_KEY },
    body: JSON.stringify({ query: "lookup_hash", search_term: hash }),
    redirect: "manual",
    signal: AbortSignal.timeout(TIME_LIMIT_MS),
  });
  if (!response.ok) return unavailable;
  const reply = z.parse(yaraifyReply, await readJson(response));
  if (reply.query_status === "no_results") return notListed;
  if (reply.query_status !== "ok" || !reply.data) return unavailable;
  const { tasks } = reply.data;
  const rules = tasks.flatMap((task) => [
    ...(task.static_results ?? []),
    ...(task.unpack_results ?? []).flatMap((unpacked) => unpacked.unpacked_yara_matches ?? []),
  ]);
  return {
    status: "listed",
    clamav: unique(tasks.flatMap((task) => task.clamav_results ?? [])),
    rules: unique(
      rules.filter(({ tlp }) => PUBLIC_SHARING_LEVELS.has(tlp)).map(({ rule_name }) => rule_name),
    ),
  };
}

async function askCircl(
  hash: string,
  upstreams: Upstreams,
  fetcher: Fetcher,
): Promise<CirclAnswer> {
  const kind = hashKindOf(hash);
  if (!kind) return unavailable;
  const response = await fetcher(`${upstreams.CIRCL_URL}/${kind}/${hash}`, {
    headers: { accept: "application/json" },
    redirect: "manual",
    signal: AbortSignal.timeout(TIME_LIMIT_MS),
  });
  if (response.status === 404) return notListed;
  if (!response.ok) return unavailable;
  const reply = z.parse(circlReply, await readJson(response));
  if (reply[circlFields[kind]]?.toLowerCase() !== hash) return unavailable;
  return {
    status: "listed",
    fileName: reply.FileName ?? null,
    source: reply.source ?? null,
    trust: reply["hashlookup:trust"] ?? null,
  };
}

export async function lookUp(
  hash: string,
  upstreams: Upstreams,
  fetcher: Fetcher,
): Promise<LookupResponse> {
  const [yaraify, circl] = await Promise.all([
    askYaraify(hash, upstreams, fetcher).catch(() => unavailable),
    askCircl(hash, upstreams, fetcher).catch(() => unavailable),
  ]);
  return { yaraify, circl, bazaar: disabled };
}
