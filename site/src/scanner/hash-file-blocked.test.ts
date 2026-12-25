import { createHash, randomBytes } from "node:crypto";
import { beforeEach, expect, test, vi } from "vitest";
import { hashInPieces } from "./hash-file.ts";

beforeEach(() => {
  vi.spyOn(WebAssembly, "compile").mockRejectedValue(
    new WebAssembly.CompileError("blocked by the page's policy"),
  );
});

test("a big file still gets the fingerprints that the browser can make itself", async () => {
  const bytes = new Uint8Array(randomBytes(100_000));
  const digest = (algorithm: string) => createHash(algorithm).update(bytes).digest("hex");
  expect(await hashInPieces(new Blob([bytes]), () => {})).toEqual({
    sha1: digest("sha1"),
    sha256: digest("sha256"),
  });
});

test("a file too big to read at once names the browser as the cause", async () => {
  const huge = new Blob(["x"]);
  Object.defineProperty(huge, "size", { value: 2 ** 30 });
  await expect(hashInPieces(huge, () => {})).rejects.toBeInstanceOf(WebAssembly.CompileError);
});
