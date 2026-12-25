export type Engine = {
  analyze(
    name: string,
    bytes: Uint8Array,
    hashesJson: string,
    onStage: (reportJson: string) => void,
  ): string;
};

export type EngineModule = {
  default(options: { module_or_path: WebAssembly.Module }): Promise<unknown>;
  Engine: new (pack: Uint8Array, catalog: Uint8Array) => Engine;
};

export type EngineParts = {
  program: WebAssembly.Module;
  pack: Uint8Array<ArrayBuffer>;
  catalog: Uint8Array<ArrayBuffer>;
};
