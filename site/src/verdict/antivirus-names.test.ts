import { describe, expect, test } from "vitest";
import { sortAntivirusNames } from "./antivirus-names.ts";

const nothing = { official: [], agreeing: [], alone: [], unwanted: [] };

describe("ClamAV's own names", () => {
  test.each([
    "Win.Trojan.Vilsel-4622",
    "Win.Malware.Genpack-6989317-0",
    "Unix.Trojan.Mirai-10008934-0",
    "Pdf.Phishing.Trojan-d2568dad23a94d95-10044375-0",
  ])("%s counts on its own", (name) => {
    expect(sortAntivirusNames([name])).toEqual({ ...nothing, official: [name] });
  });

  test.each(["PUA.Win.Packer.Aspack-30", "Heuristics.Phishing.Email.SpoofedDomain"])(
    "%s is only possibly unwanted",
    (name) => {
      expect(sortAntivirusNames([name])).toEqual({ ...nothing, unwanted: [name] });
    },
  );
});

describe("third-party names", () => {
  test.each([
    ["{HEX}php.cmdshell.gifheader.396.UNOFFICIAL", "Linux Malware Detect"],
    ["{MD5}base64.inject.unclassed.7.UNOFFICIAL", "Linux Malware Detect"],
    ["SecuriteInfo.com.Trojan.DownLoader.56609.7966.14826.UNOFFICIAL", "SecuriteInfo"],
    ["SecuriteInfo.com.HTML-18414.UNOFFICIAL", "SecuriteInfo"],
    ["winnow.malware.ab.12.UNOFFICIAL", "winnow"],
    ["Sanesecurity.Malware.26368.JsHeur.UNOFFICIAL", "Sanesecurity"],
    ["Sanesecurity.Foxhole.JS_Zip_19.UNOFFICIAL", "Sanesecurity"],
    ["ditekSHen.MALWARE.Win.Trojan.Example.UNOFFICIAL", "ditekSHen"],
    ["YARA.DITEKSHEN_MALWARE_Win_Blackmoon.UNOFFICIAL", "ditekSHen"],
    ["YARA.COD3NYM_SUSP_NET_Shellcode_Loader_Indicators_Jan24.UNOFFICIAL", "cod3nym"],
    ["MiscreantPunch.SingleXOR.EXE.5.UNOFFICIAL", "MiscreantPunch"],
    ["Porcupine.Phishing.62637.UNOFFICIAL", "Porcupine"],
  ])("%s alone is a note, and counts beside another group", (name, group) => {
    expect(sortAntivirusNames([name])).toEqual({ ...nothing, alone: [name] });
    const other =
      group === "SecuriteInfo" ? "winnow.malware.x.UNOFFICIAL" : "SecuriteInfo.com.X.UNOFFICIAL";
    const otherGroup = group === "SecuriteInfo" ? "winnow" : "SecuriteInfo";
    expect(sortAntivirusNames([name, other])).toEqual({
      ...nothing,
      agreeing: [
        { name, group },
        { name: other, group: otherGroup },
      ],
    });
  });

  test("many names from one group are still one group", () => {
    const names = [
      "SecuriteInfo.com.HTML-18414.UNOFFICIAL",
      "SecuriteInfo.com.HTML-18455.UNOFFICIAL",
    ];
    expect(sortAntivirusNames(names)).toEqual({ ...nothing, alone: names });
  });

  test.each([
    ["the YARA format says nothing about the author", "YARA.eval_post.UNOFFICIAL"],
    ["a file type is not an author", "Win.Trojan.Example.UNOFFICIAL"],
    ["an unknown group can't be told apart", "Somebody.Malware.1.UNOFFICIAL"],
  ])("%s", (_reason, name) => {
    const names = [name, "SecuriteInfo.com.X.UNOFFICIAL"];
    expect(sortAntivirusNames(names)).toEqual({ ...nothing, alone: names });
  });

  test("one author under two formats is one group", () => {
    const names = [
      "ditekSHen.MALWARE.Win.Trojan.Example.UNOFFICIAL",
      "YARA.DITEKSHEN_MALWARE_Win_Example.UNOFFICIAL",
    ];
    expect(sortAntivirusNames(names)).toEqual({ ...nothing, alone: names });
  });

  test("spam and unwanted names never count toward agreement", () => {
    const names = [
      "SecuriteInfo.com.Spam-110591.UNOFFICIAL",
      "Sanesecurity.Junk.15248.UNOFFICIAL",
      "winnow.spam.ts.12.UNOFFICIAL",
      "Sanesecurity.PUA.Tool.UNOFFICIAL",
    ];
    expect(sortAntivirusNames(names)).toEqual({ ...nothing, alone: names });
  });

  test("a name of ClamAV's own doesn't lift a lone third party", () => {
    expect(sortAntivirusNames(["Win.Trojan.Vilsel-4622", "SecuriteInfo.com.X.UNOFFICIAL"])).toEqual(
      {
        ...nothing,
        official: ["Win.Trojan.Vilsel-4622"],
        alone: ["SecuriteInfo.com.X.UNOFFICIAL"],
      },
    );
  });
});
