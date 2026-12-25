import { createMD5, createSHA1, createSHA256 } from "hash-wasm";
import { hashInBrowser } from "./digest.ts";
import type { Hashes } from "./messages.ts";

const PIECE_BYTES = 4 * 1024 * 1024;
const MOST_BYTES_AT_ONCE = 256 * 1024 * 1024;

export async function md5Of(bytes: Uint8Array): Promise<string> {
  const md5 = await createMD5();
  return md5.update(bytes).digest();
}

export async function hashInPieces(
  file: Blob,
  onProgress: (fraction: number) => void,
): Promise<Hashes> {
  const hashers = await Promise.all([createMD5(), createSHA1(), createSHA256()]).catch(
    (blocked: unknown) => {
      if (file.size > MOST_BYTES_AT_ONCE) throw blocked;
      return undefined;
    },
  );
  if (!hashers) return hashInBrowser(new Uint8Array(await file.arrayBuffer()));
  const [md5, sha1, sha256] = hashers;
  for (let start = 0; start < file.size; start += PIECE_BYTES) {
    const piece = new Uint8Array(await file.slice(start, start + PIECE_BYTES).arrayBuffer());
    for (const hasher of [md5, sha1, sha256]) hasher.update(piece);
    onProgress(Math.min(1, (start + PIECE_BYTES) / file.size));
  }
  return { md5: md5.digest(), sha1: sha1.digest(), sha256: sha256.digest() };
}
