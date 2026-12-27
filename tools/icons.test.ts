import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "vitest";
import { cubeOnBlack, SIDE, tabCube } from "../site/src/logo/cube.ts";
import { REPOSITORY } from "./engine-files.ts";
import { ico, picturesIn } from "./ico.ts";

const published = (name: string) => readFileSync(join(REPOSITORY, "site", "public", name));

const sizeOf = (png: Buffer) => {
  expect(png.toString("latin1", 1, 4)).toBe("PNG");
  return [png.readUInt32BE(16), png.readUInt32BE(20)];
};

test("the published tab icon is the current drawing", () => {
  expect(published("favicon.svg").toString().trim()).toBe(cubeOnBlack(tabCube, SIDE.tab));
});

test("favicon.ico holds the sizes that browsers and Google ask for", () => {
  const pictures = picturesIn(published("favicon.ico"));
  expect(pictures.map(({ size }) => size)).toEqual([16, 32, 48, 96]);
  for (const { size, png } of pictures) expect(sizeOf(png)).toEqual([size, size]);
});

test("an ICO file gives back the pictures it was made of", () => {
  const pictures = [
    { size: 16, png: Buffer.from("small") },
    { size: 96, png: Buffer.from("a larger one") },
  ];
  expect(picturesIn(ico(pictures))).toEqual(pictures);
});

test("the manifest names pictures of the size they have", () => {
  const { icons } = JSON.parse(published("manifest.webmanifest").toString());
  expect(icons).toHaveLength(3);
  for (const { src, sizes } of icons) expect(sizeOf(published(src)).join("x")).toBe(sizes);
});

test.each([
  ["apple-touch-icon.png", 180, 180],
  ["share.png", 1200, 630],
])("%s is %i by %i", (name, width, height) => {
  expect(sizeOf(published(name))).toEqual([width, height]);
});
