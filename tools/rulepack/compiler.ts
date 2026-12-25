import { z } from "zod";
import { loadEngine } from "../engine-files.ts";

export type RuleText = { namespace: string; path: string; text: string };
export type Rejection = { path: string; rule: string; error: string };
export type Compiled = { pack: Uint8Array; rejected: Rejection[] };
export type Compile = (files: RuleText[]) => Compiled;

const rejectionsSchema = z.array(
  z.object({ path: z.string(), rule: z.string(), error: z.string() }),
);

export async function loadEngineCompiler(directory: string): Promise<Compile> {
  const engine = await loadEngine(directory);
  return (files) => {
    const compiled = engine.compileRules(JSON.stringify(files));
    return {
      pack: compiled.pack(),
      rejected: rejectionsSchema.parse(JSON.parse(compiled.rejected())),
    };
  };
}
