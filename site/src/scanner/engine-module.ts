import type { EngineModule } from "../engine/interface.ts";

const modules = import.meta.glob<EngineModule>("../engine/generated/engine.js", { eager: true });

export const engineModule = Object.values(modules)[0];
