type Corner = readonly [x: number, y: number, z: number];
type OnTerminal = readonly [x: number, z: number];
type Path = { d: string; fill: string; name?: string };
export type CubePart = { name: "inside" | "rib" | "terminal" | "top"; paths: Path[] };

const CENTRE = 50;
const RADIUS = 42;
const HALF_WIDTH = RADIUS * Math.cos(Math.PI / 6);
const TUCKED = 0.02;

export const colours = {
  ground: "#090909",
  top: "#f1f1ea",
  shell: "#e3df2e",
  inside: "#22221f",
};

const project = ([x, y, z]: Corner): [left: number, down: number] => [
  CENTRE + (x - y) * HALF_WIDTH,
  CENTRE + ((x + y) / 2 - z) * RADIUS,
];

const rounded = (value: number) => Number(value.toFixed(2));

const outline = (corners: readonly Corner[]) =>
  `M${corners.map((corner) => project(corner).map(rounded).join(" ")).join("L")}Z`;

const onTerminal = (points: readonly OnTerminal[]): Corner[] => points.map(([x, z]) => [x, 1, z]);

const acrossOpening = (from: number, to: number, end = 1): Corner[] => [
  [1, 0, from],
  [1, end, from],
  [1, end, to],
  [1, 0, to],
];

const openingUnderTerminal = (from: number, to: number): Corner[] => [
  [1, 0, from],
  [1, 1, from],
  [1 - TUCKED, 1, from],
  [1 - TUCKED, 1, to],
  [1, 1, to],
  [1, 0, to],
];

const top = (raised = 0): Corner[] => [
  [0, 0, 1 + raised],
  [1, 0, 1 + raised],
  [1, 1, 1 + raised],
  [0, 1, 1 + raised],
];

const terminal = onTerminal([
  [0, 0],
  [1, 0],
  [1, 1],
  [0, 1],
]);

const terminalUnderTop: Corner[] = [
  [0, 1, 0],
  [1, 1, 0],
  [1, 1, 1],
  [1, 1 - TUCKED, 1],
  [0, 1 - TUCKED, 1],
  [0, 1, 1],
];

const prompt = onTerminal([
  [0.18, 0.82],
  [0.34, 0.82],
  [0.56, 0.58],
  [0.34, 0.34],
  [0.18, 0.34],
  [0.4, 0.58],
]);

const largePrompt = onTerminal([
  [0.12, 0.9],
  [0.36, 0.9],
  [0.7, 0.52],
  [0.36, 0.14],
  [0.12, 0.14],
  [0.46, 0.52],
]);

const cursor = onTerminal([
  [0.54, 0.18],
  [0.86, 0.18],
  [0.86, 0.32],
  [0.54, 0.32],
]);

const rib = (from: number, height: number): CubePart => ({
  name: "rib",
  paths: [{ d: outline(openingUnderTerminal(from, from + height)), fill: colours.shell }],
});

const inside: CubePart = {
  name: "inside",
  paths: [{ d: outline(openingUnderTerminal(0, 1)), fill: colours.inside }],
};

const lid: CubePart = { name: "top", paths: [{ d: outline(top()), fill: colours.top }] };
const shell = { d: outline(terminalUnderTop), fill: colours.shell };

export const fullCube: CubePart[] = [
  inside,
  ...[0.79, 0.55, 0.31, 0.07].map((from) => rib(from, 0.12)),
  {
    name: "terminal",
    paths: [
      shell,
      { d: outline(prompt), fill: colours.ground, name: "prompt" },
      { d: outline(cursor), fill: colours.ground, name: "cursor" },
    ],
  },
  lid,
];

export const tabCube: CubePart[] = [
  inside,
  ...[0.72, 0.36, 0].map((from) => rib(from, 0.18)),
  { name: "terminal", paths: [shell, { d: outline(largePrompt), fill: colours.ground }] },
  lid,
];

const RAISED = 4 / RADIUS;
const OPENING_START = 0.94;

export const plainCube = [
  outline(top(RAISED)),
  outline(terminal) + outline(prompt) + outline(cursor),
  ...[0.81, 0.54, 0.27, 0].map((from) => outline(acrossOpening(from, from + 0.15, OPENING_START))),
].join("");

export const VIEW_BOX = "8 4 84 92";
export const SIDE = { tab: 92, app: 108, maskable: 120 };

const pathMarkup = ({ d, fill }: Path) => `<path fill="${fill}" d="${d}"/>`;

export function cubeOnBlack(parts: readonly CubePart[], side: number): string {
  const start = CENTRE - side / 2;
  const cube = parts.flatMap(({ paths }) => paths.map(pathMarkup)).join("");
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${start} ${start} ${side} ${side}">`,
    "<title>exochange</title>",
    `<path fill="${colours.ground}" d="M${start} ${start}h${side}v${side}h-${side}z"/>`,
    cube,
    "</svg>",
  ].join("");
}
