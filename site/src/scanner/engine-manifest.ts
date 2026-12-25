import * as z from "zod/mini";

const listed = z.object({ sha256: z.string(), size: z.number() });

export type ListedFile = z.infer<typeof listed>;

export const engineManifest = z.object({
  files: z.object({ "engine_bg.wasm": listed, "rules.bin": listed, "catalog.json": listed }),
});
