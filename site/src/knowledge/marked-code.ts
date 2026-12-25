type Part = { text: string; isCode: boolean };

export const partsOf = (claim: string): Part[] =>
  claim
    .split("`")
    .map((text, index) => ({ text, isCode: index % 2 === 1 }))
    .filter(({ text }) => text !== "");
