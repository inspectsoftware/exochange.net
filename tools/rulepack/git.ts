import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export type RepositoryFile = { path: string; bytes: Buffer };

const MAX_OUTPUT_BYTES = 256 * 1024 * 1024;

function git(directory: string, args: string[], input = ""): Buffer {
  const { status, stdout, stderr, error } = spawnSync("git", ["-C", directory, ...args], {
    input,
    maxBuffer: MAX_OUTPUT_BYTES,
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
  });
  if (error) throw error;
  if (status !== 0) throw new Error(`git ${args[0]} failed: ${stderr.toString().trim()}`);
  return stdout;
}

function splitBatch(output: Buffer, entries: { path: string }[]): RepositoryFile[] {
  let position = 0;
  return entries.map(({ path }) => {
    const headerEnd = output.indexOf("\n", position);
    const size = Number(output.toString("ascii", position, headerEnd).split(" ")[2]);
    if (!Number.isInteger(size)) throw new Error(`git did not return ${path}`);
    const start = headerEnd + 1;
    position = start + size + 1;
    return { path, bytes: output.subarray(start, start + size) };
  });
}

export function readRepositoryFiles(
  repository: string,
  commit: string,
  wanted: (path: string) => boolean,
): RepositoryFile[] {
  const directory = mkdtempSync(join(tmpdir(), "rulepack-"));
  try {
    git(directory, ["init", "--quiet", "--bare"]);
    git(directory, ["remote", "add", "origin", repository]);
    git(directory, ["config", "remote.origin.promisor", "true"]);
    git(directory, ["config", "remote.origin.partialclonefilter", "blob:none"]);
    const fetchObjects = ["fetch", "--quiet", "--no-tags", "--filter=blob:none"];
    git(directory, [...fetchObjects, "--depth=1", "origin", commit]);
    const entries = git(directory, ["ls-tree", "-r", "-z", commit])
      .toString()
      .split("\0")
      .filter(Boolean)
      .map((line) => {
        const [attributes = "", path = ""] = line.split("\t");
        return { path, object: attributes.split(" ")[2] ?? "" };
      })
      .filter(({ path }) => wanted(path));
    if (entries.length === 0) throw new Error(`${repository} has none of the wanted files`);
    const objects = entries.map(({ object }) => `${object}\n`).join("");
    git(directory, [...fetchObjects, "--no-write-fetch-head", "--stdin", "origin"], objects);
    return splitBatch(git(directory, ["cat-file", "--batch"], objects), entries);
  } finally {
    rmSync(directory, { recursive: true, force: true, maxRetries: 5 });
  }
}
