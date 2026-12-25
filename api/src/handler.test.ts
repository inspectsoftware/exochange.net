import { describe, expect, test, vi } from "vitest";
import { lookupResponse } from "../../shared/contract.ts";
import { handle, type Services } from "./handler.ts";

const sha256 = "a".repeat(64);
const allow = { limit: async () => ({ success: true }) };
const refuse = { limit: async () => ({ success: false }) };
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

function services(overrides: Partial<Services> = {}): Services {
  return {
    upstreams: {
      YARAIFY_URL: "https://yaraify.test/",
      CIRCL_URL: "https://circl.test/lookup",
      ABUSECH_AUTH_KEY: "test-key",
    },
    fetcher: vi.fn(async (url: string) =>
      url.startsWith("https://circl.test")
        ? new Response(null, { status: 404 })
        : json({ query_status: "no_results" }),
    ),
    visitorLimit: allow,
    siteLimit: allow,
    addCount: vi.fn(async () => {}),
    now: () => new Date("2026-12-22T23:59:59Z"),
    ...overrides,
  };
}

function post(path: string, body: BodyInit, headers: Record<string, string> = {}): Request {
  return new Request(`https://exochange.test${path}`, {
    method: "POST",
    body,
    headers: { "content-type": "application/json", "sec-fetch-site": "same-origin", ...headers },
  });
}

const lookupWith = async (
  yaraify: Response | Error,
  circl: Response = new Response(null, { status: 404 }),
  hash = sha256,
) => {
  const response = await handle(
    post("/api/lookup", JSON.stringify({ hash })),
    services({
      fetcher: async (url) => {
        if (url.startsWith("https://circl.test")) return circl;
        if (yaraify instanceof Error) throw yaraify;
        return yaraify;
      },
    }),
  );
  return lookupResponse.parse(await response.json());
};

const askCircl = async (reply: unknown, hash = sha256) =>
  (await lookupWith(json({ query_status: "no_results" }), json(reply), hash)).circl;

const rule = (rule_name: string, tlp: string) => ({ rule_name, author: null, tlp });
const task = {
  clamav_results: ["Win.Malware.Test-1"],
  static_results: [rule("Public_Rule", "WHITE"), rule("Private_Rule", "AMBER")],
  unpack_results: [{ unpacked_yara_matches: [rule("Inner_Rule", "CLEAR"), rule("xxx", "GREEN")] }],
};
const askYaraify = async (data: unknown) =>
  (await lookupWith(json({ query_status: "ok", data }))).yaraify;

function limitOf(allowed: number) {
  const used = new Map<string, number>();
  return {
    limit: async ({ key }: { key: string }) => {
      const count = (used.get(key) ?? 0) + 1;
      used.set(key, count);
      return { success: count <= allowed };
    },
  };
}

describe("requests that are refused", () => {
  const lookup = JSON.stringify({ hash: sha256 });
  test.each([
    ["another site", post("/api/lookup", lookup, { "sec-fetch-site": "cross-site" }), 403],
    ["a sibling site", post("/api/lookup", lookup, { "sec-fetch-site": "same-site" }), 403],
    ["plain text", post("/api/lookup", lookup, { "content-type": "text/plain" }), 415],
    ["broken JSON", post("/api/lookup", "{"), 400],
    ["an empty body", post("/api/lookup", ""), 400],
    ["a short hash", post("/api/lookup", JSON.stringify({ hash: "abc" })), 400],
    ["an uppercase hash", post("/api/lookup", JSON.stringify({ hash: "A".repeat(64) })), 400],
    ["an extra field", post("/api/lookup", JSON.stringify({ hash: sha256, name: "x" })), 400],
    ["a large body", post("/api/lookup", lookup + " ".repeat(200)), 413],
    ["an unknown verdict", post("/api/count", '{"verdict":"safe","type":"pe"}'), 400],
    ["an unknown route", post("/api/other", lookup), 404],
    ["GET", new Request("https://exochange.test/api/lookup"), 405],
    ["a half character", post("/api/lookup", new Uint8Array([0x7b, 0xe2, 0x82])), 400],
    ["bytes that aren't text", post("/api/lookup", new Uint8Array([0x7b, 0xff, 0xfe])), 400],
    ["more data in the address", post("/api/lookup?name=invoice.pdf", lookup), 400],
    [
      "a counter with an address query",
      post("/api/count?x", '{"verdict":"malicious","type":"pe"}'),
      400,
    ],
  ])("%s", async (_name, request, status) => {
    const used = services();
    const response = await handle(request, used);
    expect(response.status).toBe(status);
    expect(used.fetcher).not.toHaveBeenCalled();
    expect(used.addCount).not.toHaveBeenCalled();
  });

  test.each([
    ["lookup", "visitorLimit", lookup],
    ["lookup", "siteLimit", lookup],
    ["count", "visitorLimit", '{"verdict":"malicious","type":"pe"}'],
    ["count", "siteLimit", '{"verdict":"malicious","type":"pe"}'],
  ] as const)("a %s over the %s", async (route, limit, body) => {
    const used = services({ [limit]: refuse });
    const response = await handle(post(`/api/${route}`, body), used);
    expect(response.status).toBe(429);
    expect(used.fetcher).not.toHaveBeenCalled();
    expect(used.addCount).not.toHaveBeenCalled();
  });
});

describe("limits", () => {
  const statusFor = async (used: Services, address: string) => {
    const body = JSON.stringify({ hash: sha256 });
    const request = post("/api/lookup", body, { "cf-connecting-ip": address });
    return (await handle(request, used)).status;
  };

  test("a visitor who floods the lookup doesn't use up everybody's share", async () => {
    const used = services({ visitorLimit: limitOf(30), siteLimit: limitOf(300) });
    for (let request = 0; request < 400; request++) await statusFor(used, "203.0.113.9");
    expect(await statusFor(used, "203.0.113.9")).toBe(429);
    expect(await statusFor(used, "203.0.113.10")).toBe(200);
  });

  test.each([
    ["one IPv6 home network", "2001:db8:1:2::1", "2001:DB8:1:2:ffff:0:0:9", 429],
    ["a short form of the same network", "2001:db8::1", "2001:0db8:0:0:5::", 429],
    ["two IPv6 networks", "2001:db8:1:2::1", "2001:db8:1:3::1", 200],
    ["two IPv4 addresses", "203.0.113.9", "203.0.113.10", 200],
  ])("%s", async (_name, first, second, status) => {
    const used = services({ visitorLimit: limitOf(1) });
    expect(await statusFor(used, first)).toBe(200);
    expect(await statusFor(used, second)).toBe(status);
  });
});

describe("lookups", () => {
  test("send only the hash, never the address of the visitor", async () => {
    const used = services();
    const response = await handle(
      post("/api/lookup", JSON.stringify({ hash: sha256 }), { "cf-connecting-ip": "203.0.113.9" }),
      used,
    );
    expect(await response.json()).toEqual({
      yaraify: { status: "not-listed" },
      circl: { status: "not-listed" },
      bazaar: { status: "disabled" },
    });
    expect(JSON.stringify(vi.mocked(used.fetcher).mock.calls)).not.toContain("203.0.113.9");
    expect(response.headers.get("cache-control")).toBe("no-store");
  });

  test.each([
    [32, "md5"],
    [40, "sha1"],
    [64, "sha256"],
  ])("route a %i character hash to CIRCL's %s path", async (length, path) => {
    const used = services();
    const hash = "b".repeat(length);
    await handle(post("/api/lookup", JSON.stringify({ hash })), used);
    expect(vi.mocked(used.fetcher).mock.calls.map(([url]) => url)).toContain(
      `https://circl.test/lookup/${path}/${hash}`,
    );
  });

  test("collect detections once and hide rules that are not public", async () => {
    expect(await askYaraify({ tasks: [task, task] })).toEqual({
      status: "listed",
      clamav: ["Win.Malware.Test-1"],
      rules: ["Public_Rule", "Inner_Rule"],
    });
  });

  test("a file with no detections in any list is still listed", async () => {
    const quiet = { clamav_results: null, static_results: [], unpack_results: null };
    expect(await askYaraify({ tasks: [quiet] })).toEqual({
      status: "listed",
      clamav: [],
      rules: [],
    });
  });

  test.each([
    ["no tasks", {}],
    ["tasks of another shape", { tasks: { first: task } }],
    ["a detection of another shape", { tasks: [{ ...task, clamav_results: [{ name: "x" }] }] }],
    ["a rule of another shape", { tasks: [{ ...task, static_results: [{ rule: "x" }] }] }],
    ["one odd task beside a good one", { tasks: [task, "x"] }],
    ["no known list in a task", { tasks: [{ clamav: ["Win.Malware.Test-1"] }] }],
  ])("a YARAify reply with %s is no answer", async (_name, data) => {
    expect(await askYaraify(data)).toEqual({ status: "unavailable" });
  });

  test("a rule behind hundreds of others still arrives", async () => {
    const many = Array.from({ length: 900 }, (_, index) => rule(`Rule_${index}`, "WHITE"));
    const answer = await askYaraify({ tasks: [{ ...task, static_results: many }] });
    expect(answer).toMatchObject({ rules: expect.arrayContaining(["Rule_899"]) });
  });

  test.each([
    ["sha256", "SHA-256", sha256],
    ["sha1", "SHA-1", "c".repeat(40)],
    ["md5", "MD5", "d".repeat(32)],
  ])("report CIRCL's published software for %s", async (_kind, field, hash) => {
    const listing = { FileName: "notepad.exe", source: "CIRCL", "hashlookup:trust": 50 };
    expect(await askCircl({ ...listing, [field]: hash.toUpperCase() }, hash)).toEqual({
      status: "listed",
      fileName: "notepad.exe",
      source: "CIRCL",
      trust: 50,
    });
  });

  test.each([
    ["nothing", {}],
    ["only a message", { message: "Non existing SHA-256" }],
    ["another file", { FileName: "a.exe", source: "x", "SHA-256": "b".repeat(64) }],
    ["no fingerprint", { FileName: "a.exe", source: "x", "hashlookup:trust": 50 }],
  ])("a CIRCL reply that names %s is no answer", async (_name, reply) => {
    expect(await askCircl(reply)).toEqual({ status: "unavailable" });
  });

  test("very long text from the lists is cut", async () => {
    const long = "x".repeat(50_000);
    const yaraify = await askYaraify({
      tasks: [{ ...task, clamav_results: [long], static_results: [rule(long, "WHITE")] }],
    });
    const circl = await askCircl({ FileName: long, source: long, "SHA-256": sha256 });
    for (const answer of [yaraify, circl]) {
      expect(answer.status).toBe("listed");
      expect(JSON.stringify(answer).length).toBeLessThan(700);
    }
  });

  test.each([
    ["is unreachable", new TypeError("network")],
    ["times out", new DOMException("timeout", "TimeoutError")],
    ["fails", json({}, 500)],
    ["redirects", new Response(null, { status: 302 })],
    ["sends broken JSON", new Response("<html>")],
    ["changes its format", json({ unexpected: true })],
    ["uses an unknown status", json({ query_status: "user_blacklisted" })],
    ["sends far too much", new Response(new Uint8Array(2_000_001))],
  ])("carry on when a source %s", async (_name, failure) => {
    const answer = await lookupWith(failure);
    expect(answer.yaraify.status).toBe("unavailable");
    expect(answer.circl.status).toBe("not-listed");
  });

  test("skip YARAify when it has no key", async () => {
    const used = services();
    used.upstreams = {
      YARAIFY_URL: "https://yaraify.test/",
      CIRCL_URL: "https://circl.test/lookup",
    };
    const response = await handle(post("/api/lookup", JSON.stringify({ hash: sha256 })), used);
    expect(lookupResponse.parse(await response.json()).yaraify.status).toBe("disabled");
    expect(used.fetcher).toHaveBeenCalledTimes(1);
  });
});

describe("counting", () => {
  const body = JSON.stringify({ verdict: "not-analyzed", type: "other" });

  test("adds one to the UTC day and nothing about the visitor", async () => {
    const used = services();
    const response = await handle(post("/api/count", body), used);
    expect(response.status).toBe(204);
    expect(used.addCount).toHaveBeenCalledExactlyOnceWith("2026-12-22", {
      verdict: "not-analyzed",
      type: "other",
    });
  });

  test("hides why storage failed", async () => {
    const failing = async () => {
      throw new Error("D1 secret detail");
    };
    const response = await handle(post("/api/count", body), services({ addCount: failing }));
    expect(response.status).toBe(500);
    expect(await response.text()).not.toContain("secret");
  });
});
