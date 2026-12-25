const HEADING = /<(\/?)h([1-5])(?=[\s>])/g;
const TITLE = /<h1[\s>][\s\S]*?<\/h1>/;
const INLINE_STYLE = / style="[^"]*"/g;

export const asSection = (document: string): string =>
  document
    .replace(TITLE, "")
    .replace(INLINE_STYLE, "")
    .replace(HEADING, (_tag, slash: string, level: string) => `<${slash}h${Number(level) + 1}`)
    .trim();
