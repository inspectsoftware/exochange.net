import { createHash, randomBytes } from "node:crypto";
import { describe, expect, test, vi } from "vitest";
import { hashInBrowser } from "./digest.ts";
import { hashInPieces, md5Of } from "./hash-file.ts";

const expected = (bytes: Uint8Array) => ({
  md5: createHash("md5").update(bytes).digest("hex"),
  sha1: createHash("sha1").update(bytes).digest("hex"),
  sha256: createHash("sha256").update(bytes).digest("hex"),
});
const random = (size: number) => new Uint8Array(randomBytes(size));

test.each([1, 1_000_000])("hashes %i bytes at once like Node does", async (size) => {
  const bytes = random(size);
  expect({ ...(await hashInBrowser(bytes)), md5: await md5Of(bytes) }).toEqual(expected(bytes));
});

describe("hashInPieces", () => {
  test.each([1, 4_194_303, 4_194_304, 4_194_305, 9_000_000])(
    "matches Node for %i bytes",
    async (size) => {
      const bytes = random(size);
      const onProgress = vi.fn();
      expect(await hashInPieces(new Blob([bytes]), onProgress)).toEqual(expected(bytes));
      expect(onProgress).toHaveBeenLastCalledWith(1);
    },
  );

  test("passes on a read error", async () => {
    const file = new Blob(["x"]);
    vi.spyOn(file, "slice").mockImplementation(() => {
      throw new DOMException("gone", "NotReadableError");
    });
    await expect(hashInPieces(file, () => {})).rejects.toThrow("gone");
  });
});
