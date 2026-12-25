import type { Hashes } from "./messages.ts";

export async function digestHex(
  algorithm: "SHA-1" | "SHA-256",
  bytes: Uint8Array<ArrayBuffer>,
): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest(algorithm, bytes));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function hashInBrowser(bytes: Uint8Array<ArrayBuffer>): Promise<Hashes> {
  const [sha1, sha256] = await Promise.all([
    digestHex("SHA-1", bytes),
    digestHex("SHA-256", bytes),
  ]);
  return { sha1, sha256 };
}
