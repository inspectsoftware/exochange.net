import * as z from "zod/mini";
import { type CountRequest, countRequest, lookupRequest } from "../../shared/contract.ts";
import { type Fetcher, lookUp, type Upstreams } from "./upstream.ts";

type Limiter = { limit(options: { key: string }): Promise<{ success: boolean }> };

export type Services = {
  upstreams: Upstreams;
  fetcher: Fetcher;
  visitorLimit: Limiter;
  siteLimit: Limiter;
  addCount(day: string, count: CountRequest): Promise<void>;
  now(): Date;
};

const BODY_LIMIT_BYTES = 128;

const headers = {
  "cache-control": "no-store",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
  "content-type": "application/json; charset=utf-8",
  "cross-origin-resource-policy": "same-origin",
  "referrer-policy": "no-referrer",
  "strict-transport-security": "max-age=31536000",
  "x-content-type-options": "nosniff",
};

class Refusal extends Error {
  readonly status: number;
  constructor(status: number, reason: string) {
    super(reason);
    this.status = status;
  }
}

function reply(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: { ...headers, ...extra },
  });
}

async function readSmallBody(request: Request): Promise<string> {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let text = "";
  if (!request.body) return text;
  for await (const chunk of request.body as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.byteLength;
    if (size > BODY_LIMIT_BYTES) throw new Refusal(413, "too-large");
    text += decoder.decode(chunk, { stream: true });
  }
  return text + decoder.decode();
}

async function readRequest<Schema extends z.ZodMiniType>(
  request: Request,
  schema: Schema,
): Promise<z.infer<Schema>> {
  if (request.headers.get("sec-fetch-site") !== "same-origin") throw new Refusal(403, "forbidden");
  if (request.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") {
    throw new Refusal(415, "json-only");
  }
  try {
    return z.parse(schema, JSON.parse(await readSmallBody(request)));
  } catch (error) {
    throw error instanceof Refusal ? error : new Refusal(400, "invalid");
  }
}

const groupsIn = (part: string) => part.split(":").filter((group) => group !== "");

function networkOf(address: string): string {
  if (!address.includes(":")) return address;
  const [start = [], end = []] = address.split("::").map(groupsIn);
  const zeros = Array<string>(Math.max(0, 8 - start.length - end.length)).fill("0");
  return [...start, ...zeros, ...end]
    .slice(0, 4)
    .map((group) => Number.parseInt(group, 16).toString(16))
    .join(":");
}

async function enforceLimits(request: Request, route: string, services: Services): Promise<void> {
  const visitor = networkOf(request.headers.get("cf-connecting-ip") ?? "unknown");
  const visitorAnswer = await services.visitorLimit.limit({ key: `${route}:${visitor}` });
  if (!visitorAnswer.success) throw new Refusal(429, "busy");
  const siteAnswer = await services.siteLimit.limit({ key: route });
  if (!siteAnswer.success) throw new Refusal(429, "busy");
}

async function route(request: Request, services: Services): Promise<Response> {
  const { pathname, search } = new URL(request.url);
  if (pathname !== "/api/lookup" && pathname !== "/api/count") throw new Refusal(404, "not-found");
  if (search !== "") throw new Refusal(400, "invalid");
  if (request.method !== "POST") return reply(405, { error: "post-only" }, { allow: "POST" });
  if (pathname === "/api/lookup") {
    const { hash } = await readRequest(request, lookupRequest);
    await enforceLimits(request, pathname, services);
    return reply(200, await lookUp(hash, services.upstreams, services.fetcher));
  }
  const count = await readRequest(request, countRequest);
  await enforceLimits(request, pathname, services);
  await services.addCount(services.now().toISOString().slice(0, 10), count);
  return reply(204, null);
}

export async function handle(request: Request, services: Services): Promise<Response> {
  try {
    return await route(request, services);
  } catch (error) {
    if (error instanceof Refusal) return reply(error.status, { error: error.message });
    return reply(500, { error: "failed" });
  }
}
