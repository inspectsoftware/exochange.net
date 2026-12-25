import { expect, test } from "vitest";
import { asSection } from "./results-section.ts";

test.each([
  ["drops the document title", '<h1 id="results">Results</h1>\n<p>One</p>', "<p>One</p>"],
  [
    "moves headings one level down",
    '<h2 id="speed">Speed</h2><h3>Phones</h3><header></header>',
    '<h3 id="speed">Speed</h3><h4>Phones</h4><header></header>',
  ],
  [
    "leaves out inline styles, which the header policy blocks",
    '<td style="text-align: right">64%</td><pre class="code" style="color:red">x</pre>',
    '<td>64%</td><pre class="code">x</pre>',
  ],
])("%s", (_what, document, section) => {
  expect(asSection(document)).toBe(section);
});
