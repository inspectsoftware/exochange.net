import { engineManifest, type ListedFile } from "./engine-manifest.ts";

export type EngineFile = ListedFile & { url: string };
export type EngineFiles = Record<"program" | "pack" | "catalog", EngineFile>;

const FOLDER = "../engine/generated";
const addresses = import.meta.glob<string>(
  "../engine/generated/{engine_bg.wasm,rules.bin,catalog.json}",
  { eager: true, query: "?url", import: "default" },
);
const manifests = import.meta.glob("../engine/generated/manifest.json", {
  eager: true,
  import: "default",
});

function findEngineFiles(): EngineFiles | undefined {
  const manifest = engineManifest.safeParse(manifests[`${FOLDER}/manifest.json`]);
  if (!manifest.success) return undefined;
  const { files } = manifest.data;
  const named = (name: keyof typeof files): EngineFile => ({
    ...files[name],
    url: addresses[`${FOLDER}/${name}`] ?? "",
  });
  return {
    program: named("engine_bg.wasm"),
    pack: named("rules.bin"),
    catalog: named("catalog.json"),
  };
}

export const engineFiles = findEngineFiles();
