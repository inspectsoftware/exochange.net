import { describe, expect, test } from "vitest";
import { findHash } from "./hash-text.ts";

const md5 = "44d88612fea8a8f36de82e1278abb02f";
const sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

describe("findHash", () => {
  test.each([
    ["plain", sha256, sha256],
    ["spaces around", `  ${md5}\n`, md5],
    ["uppercase", sha256.toUpperCase(), sha256],
    ["sha256sum output", `${sha256} *setup.exe`, sha256],
    ["labelled", `SHA256: ${sha256}`, sha256],
    ["the same hash twice", `${md5} ${md5.toUpperCase()}`, md5],
  ])("accepts %s", (_name, text, hash) => {
    expect(findHash(text)).toEqual({ found: hash });
  });

  test.each([
    ["nothing", ""],
    ["words", "is this file malware"],
    ["one character short", sha256.slice(1)],
    ["one character long", `${sha256}a`],
    ["letters outside hex", `g${md5.slice(1)}`],
  ])("finds no hash in %s", (_name, text) => {
    expect(findHash(text)).toEqual({ problem: "none" });
  });

  test("asks for one hash when given two", () => {
    expect(findHash(`${md5} ${sha256}`)).toEqual({ problem: "several" });
  });
});
