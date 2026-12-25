export type StixObject = {
  type: string;
  spec_version: "2.1";
  id: string;
  [property: string]: unknown;
};

export type ObjectFactory = {
  create: (type: string, properties: object) => StixObject;
  relate: (
    source: StixObject,
    relationship: "indicates" | "based-on",
    target: StixObject,
    confidence?: number,
  ) => StixObject;
};

export const scanner: StixObject = {
  type: "identity",
  spec_version: "2.1",
  id: "identity--a9119784-57a3-4169-b60b-f1a66c8ff922",
  created: "2026-12-22T00:00:00.000Z",
  modified: "2026-12-22T00:00:00.000Z",
  name: "exochange",
  description:
    "A malware scanner that runs inside the visitor's browser. Its results are automatic and no person reviews them.",
  identity_class: "system",
};

export function objectsCreatedAt(created: string): ObjectFactory {
  const create: ObjectFactory["create"] = (type, properties) => ({
    type,
    spec_version: "2.1",
    id: `${type}--${crypto.randomUUID()}`,
    created_by_ref: scanner.id,
    created,
    modified: created,
    ...properties,
  });
  return {
    create,
    relate: (source, relationship, target, confidence) =>
      create("relationship", {
        relationship_type: relationship,
        source_ref: source.id,
        target_ref: target.id,
        ...(confidence !== undefined && { confidence }),
      }),
  };
}
