import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { z } from "zod";
import { type RepositoryFile, readRepositoryFiles } from "./git.ts";
import { isWantedFile, type Source } from "./sources.ts";

export type SourceFile = { path: string; text: string };
export type ReadFiles = typeof readRepositoryFiles;

const cacheSchema = z.object({
  selection: z.string(),
  files: z.array(z.object({ path: z.string(), base64: z.base64() })),
});

const MAX_CACHE_BYTES = 256 * 1024 * 1024;

const sha256 = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");

const byPath = (a: { path: string }, b: { path: string }) =>
  a.path < b.path ? -1 : Number(a.path > b.path);

export const digestOf = (files: RepositoryFile[]): string =>
  sha256(
    files
      .toSorted(byPath)
      .map(({ path, bytes }) => `${sha256(bytes)}  ${path}\n`)
      .join(""),
  );

const selectionOf = ({ repository, commit, licenceFile, include, exclude }: Source) =>
  JSON.stringify([repository, commit, licenceFile, include, exclude]);

function readCache(file: string, source: Source): RepositoryFile[] | undefined {
  if (!existsSync(file)) return undefined;
  const json = gunzipSync(readFileSync(file), { maxOutputLength: MAX_CACHE_BYTES }).toString();
  const { selection, files } = cacheSchema.parse(JSON.parse(json));
  if (selection !== selectionOf(source)) return undefined;
  return files.map(({ path, base64 }) => ({ path, bytes: Buffer.from(base64, "base64") }));
}

function writeCache(file: string, source: Source, files: RepositoryFile[]) {
  const entries = files.map(({ path, bytes }) => ({ path, base64: bytes.toString("base64") }));
  writeFileSync(file, gzipSync(JSON.stringify({ selection: selectionOf(source), files: entries })));
}

export function sourceFiles(
  id: string,
  source: Source,
  cacheDirectory: string,
  readFiles: ReadFiles = readRepositoryFiles,
): SourceFile[] {
  const cacheFile = join(cacheDirectory, `${id}.json.gz`);
  const cached = readCache(cacheFile, source);
  const files =
    cached ??
    readFiles(source.repository, source.commit, (path) => isWantedFile(source, path)).toSorted(
      byPath,
    );
  const digest = digestOf(files);
  if (digest !== source.digest) {
    throw new Error(
      `${id}: the files at ${source.commit} have the digest ${digest}, but rules/sources.json expects ${source.digest}`,
    );
  }
  if (cached === undefined) {
    mkdirSync(cacheDirectory, { recursive: true });
    writeCache(cacheFile, source, files);
  }
  const decoder = new TextDecoder("utf-8", { fatal: true });
  return files.map(({ path, bytes }) => ({ path, text: decoder.decode(bytes) }));
}
