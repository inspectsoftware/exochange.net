import type { Report } from "../../../shared/report.ts";
import type { Finding } from "./findings.ts";

const TEST_STRING_LENGTH = 68;
const LINE_BREAK_LENGTH = 2;

const fingerprints: ReadonlySet<string> = new Set([
  "44d88612fea8a8f36de82e1278abb02f",
  "3395856ce81f2b7382dee72602f798b642f14140",
  "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
  "69630e4574ec6798239b091cda43dca0",
  "cf8bd9dfddff007f75adf4c2be48005cea317c62",
  "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
  "e7e5fa40569514ec442bbdf755d89c2f",
  "a6c80ce949469cc86f6c22355f4d3bb8773fc634",
  "8b3f191819931d1f2cef7289239b5f77c00b079847b9c2636e56854d1e5eff71",
]);

const holdsOnlyTheTestString = ({ file, rules }: Report): boolean =>
  file.size <= TEST_STRING_LENGTH + LINE_BREAK_LENGTH &&
  rules.some(
    ({ name, matches }) =>
      /eicar/i.test(name) &&
      matches.some(({ offset, length }) => offset === 0 && length === TEST_STRING_LENGTH),
  );

export const isTestFile = (hash: string | undefined, report: Report | undefined): boolean =>
  (hash !== undefined && fingerprints.has(hash)) ||
  (report !== undefined && holdsOnlyTheTestString(report));

export const testFileFinding = (hash: string | undefined, reactions: Finding[]): Finding => ({
  signal: "test-file",
  proof: [
    {
      from: "file",
      evidence: {
        kind: "fact",
        id: "test-file",
        label: "Fingerprint of the file",
        value: hash ?? "",
      },
    },
    ...reactions.flatMap(({ proof }) => proof),
  ],
});
