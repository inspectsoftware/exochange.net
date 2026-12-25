import { pathToFileURL } from "node:url";
import { build } from "astro";

const [content = "", outDir = ""] = process.argv.slice(2);
process.env.EXOCHANGE_CONTENT = `${pathToFileURL(content).href}/`;
process.env.EXOCHANGE_WITHOUT_ENGINE = "1";
await build({ root: "site", outDir, cacheDir: `${outDir}-cache`, logLevel: "warn" });
