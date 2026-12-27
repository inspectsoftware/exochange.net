import { readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { join } from "node:path";
import { chromium } from "@playwright/test";
import { colours, cubeOnBlack, fullCube, SIDE, tabCube } from "../site/src/logo/cube.ts";
import { REPOSITORY } from "./engine-files.ts";
import { ico } from "./ico.ts";

const PUBLIC = join(REPOSITORY, "site", "public");
const TAB_SIZES = [16, 32, 48, 96];
const SHARED = { width: 1200, height: 630 };

const typeface = createRequire(import.meta.url).resolve(
  "@fontsource-variable/archivo/files/archivo-latin-wdth-normal.woff2",
);

const sharedPage = async () => `
  <style>
    @font-face {
      font-family: Archivo;
      src: url(data:font/woff2;base64,${await readFile(typeface, "base64")});
      font-weight: 100 900;
      font-stretch: 62% 125%;
    }
    body {
      display: flex;
      align-items: center;
      gap: 56px;
      height: 630px;
      margin: 0;
      padding-left: 64px;
      background: ${colours.ground};
      color: ${colours.top};
      font: 800 172px / 0.9 Archivo;
      font-stretch: 62%;
      letter-spacing: -0.018em;
    }
    svg { flex: none; width: 420px; }
    p {
      margin: 32px 0 0;
      color: ${colours.shell};
      font-size: 72px;
      letter-spacing: -0.005em;
      word-spacing: 0.08em;
    }
  </style>
  ${cubeOnBlack(fullCube, SIDE.tab)}
  <div>exochange<p>Is this file malware?</p></div>`;

const browser = await chromium.launch();
const page = await browser.newPage();

async function picture(svg: string, size: number): Promise<Buffer> {
  await page.setViewportSize({ width: size, height: size });
  await page.setContent(`<style>body { margin: 0 } svg { display: block }</style>${svg}`);
  return page.screenshot();
}

const save = (name: string, content: string | Buffer) => writeFile(join(PUBLIC, name), content);

const tab = cubeOnBlack(tabCube, SIDE.tab);
const tabPictures = [];
for (const size of TAB_SIZES) tabPictures.push({ size, png: await picture(tab, size) });
await save("favicon.svg", `${tab}\n`);
await save("favicon.ico", ico(tabPictures));

const app = cubeOnBlack(fullCube, SIDE.app);
await save("apple-touch-icon.png", await picture(app, 180));
await save("icon-192.png", await picture(app, 192));
await save("icon-512.png", await picture(app, 512));
await save("icon-maskable-512.png", await picture(cubeOnBlack(fullCube, SIDE.maskable), 512));

await page.setViewportSize(SHARED);
await page.setContent(await sharedPage());
await page.evaluate("document.fonts.ready.then(() => undefined)");
await save("share.png", await page.screenshot());
await browser.close();
