import { expect, test } from "vitest";
import { cubeOnBlack, fullCube, plainCube, SIDE, tabCube } from "./cube.ts";

const CENTRE = 50;
const SAFE_SHARE_OF_MASKABLE_ICON = 0.4;

const pointsOf = (d: string) =>
  [...d.matchAll(/(-?[\d.]+) (-?[\d.]+)/g)].map(([, x, y]) => [Number(x), Number(y)] as const);

const farthestPoint = (paths: string[]) =>
  Math.max(...paths.flatMap(pointsOf).map(([x, y]) => Math.hypot(x - CENTRE, y - CENTRE)));

const pathsOf = (parts: typeof fullCube) => parts.flatMap(({ paths }) => paths.map(({ d }) => d));

test("the cube stands in the middle of its square", () => {
  const points = pathsOf(fullCube).flatMap(pointsOf);
  const across = points.map(([x]) => x);
  const down = points.map(([, y]) => y);
  expect(Math.min(...across) + Math.max(...across)).toBeCloseTo(2 * CENTRE);
  expect(Math.min(...down) + Math.max(...down)).toBeCloseTo(2 * CENTRE);
});

test("a phone that cuts the icon to a circle doesn't cut the cube", () => {
  expect(farthestPoint(pathsOf(fullCube))).toBeLessThan(
    SIDE.maskable * SAFE_SHARE_OF_MASKABLE_ICON,
  );
});

test("the full cube has a prompt with a cursor and four ribs, the tab cube three and no cursor", () => {
  const ribs = (parts: typeof fullCube) => parts.filter(({ name }) => name === "rib").length;
  const hasCursor = (parts: typeof fullCube) =>
    parts.some(({ paths }) => paths.some(({ name }) => name === "cursor"));
  expect([ribs(fullCube), hasCursor(fullCube)]).toEqual([4, true]);
  expect([ribs(tabCube), hasCursor(tabCube)]).toEqual([3, false]);
});

test("the parts of the plain cube don't touch, so one colour is enough", () => {
  const [top = "", terminal = ""] = plainCube.split("Z");
  const lowestOfTop = Math.max(...pointsOf(top).map(([, y]) => y));
  const highestAtFront = Math.min(
    ...pointsOf(terminal)
      .filter(([x]) => x === CENTRE)
      .map(([, y]) => y),
  );
  expect(highestAtFront - lowestOfTop).toBeGreaterThan(3);
});

test("the icon has its own black square and no address besides the SVG namespace", () => {
  const icon = cubeOnBlack(tabCube, SIDE.tab);
  expect(icon).toContain('fill="#090909" d="M4 4h92v92h-92z"');
  expect(icon.match(/https?:/g)).toHaveLength(1);
});
