import { toFileText } from "./file-text.ts";
import { LIVE_VALUES_NOTICE } from "./live-values.ts";
import { describeOmitted, describePartialScan, HARMLESS_TEST_NOTICE } from "./stix-notes.ts";
import { objectsCreatedAt, scanner } from "./stix-objects.ts";
import { observeScannedFile, observeValues } from "./stix-observables.ts";
import { threatObjects } from "./stix-threat.ts";
import type { ExportedScan } from "./verdict.ts";

export async function toStix({ report, verdict, scannedAt }: ExportedScan): Promise<string> {
  const { level, finished, harmlessTest, summary, notes } = verdict;
  const time = scannedAt.toISOString();
  const factory = objectsCreatedAt(time);
  const { foundValues, omitted } = await observeValues(report.indicators);
  const scannedFile = await observeScannedFile(report, foundValues);
  const observables = new Map(
    [scannedFile, ...foundValues.map(({ observation }) => observation)]
      .flatMap(({ object, folder }) => (folder ? [object, folder] : [object]))
      .map((object) => [object.id, object]),
  );
  const observedData = factory.create("observed-data", {
    first_observed: time,
    last_observed: time,
    number_observed: 1,
    object_refs: [...observables.keys()],
  });
  const threat =
    !harmlessTest && (level === "malicious" || level === "suspicious")
      ? threatObjects({ report, level, verdict, scannedFile, foundValues, observedData }, factory)
      : [];
  const noteObjects = [
    ["Result", [summary, ...notes.map(({ text }) => text)].join("\n")],
    ...(harmlessTest ? [["Harmless test file", HARMLESS_TEST_NOTICE]] : []),
    ...(foundValues.length === 0 ? [] : [["Live values", LIVE_VALUES_NOTICE]]),
    ...(finished ? [] : [["Partial scan", describePartialScan(report)]]),
    ...(omitted.length === 0 ? [] : [["Values left out", describeOmitted(omitted)]]),
  ].map(([abstract, content]) =>
    factory.create("note", {
      abstract,
      content,
      object_refs: [observedData.id, scannedFile.object.id],
    }),
  );

  return toFileText({
    type: "bundle",
    id: `bundle--${crypto.randomUUID()}`,
    objects: [scanner, ...observables.values(), observedData, ...threat, ...noteObjects],
  });
}
