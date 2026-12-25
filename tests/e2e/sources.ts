import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { json } from "node:stream/consumers";
import { samples } from "./samples.ts";

const LATER_THAN_THE_API_WAITS_MS = 6_000;

const flaggedReply = {
  query_status: "ok",
  data: {
    tasks: [{ clamav_results: ["Win.Trojan.Test-1"], static_results: [], unpack_results: [] }],
  },
};

const send = (response: ServerResponse, status: number, body: unknown) =>
  response.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));

async function answerYaraify(request: IncomingMessage, response: ServerResponse) {
  const { search_term: hash } = (await json(request)) as { search_term: string };
  const reply = hash === samples.flagged.sha256 ? flaggedReply : { query_status: "no_results" };
  const delay = hash === samples.slow.sha256 ? LATER_THAN_THE_API_WAITS_MS : 0;
  setTimeout(() => send(response, 200, reply), delay);
}

createServer((request, response) => {
  if (request.method === "POST") {
    answerYaraify(request, response);
  } else if (request.url === `/circl/sha256/${samples.published.sha256}`) {
    send(response, 200, {
      FileName: "tool.exe",
      source: "test",
      "hashlookup:trust": 50,
      "SHA-256": samples.published.sha256.toUpperCase(),
    });
  } else {
    send(response, request.url === "/" ? 200 : 404, {});
  }
}).listen(8932, "127.0.0.1");
