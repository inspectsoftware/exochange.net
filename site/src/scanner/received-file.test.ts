import { describe, expect, test } from "vitest";
import { pastedFile, receivedFile } from "./received-file.ts";

const entry = (isDirectory: boolean) => ({ isDirectory }) as FileSystemEntry;
const fileItem = (file: File) =>
  ({
    kind: "file",
    getAsFile: () => file,
    webkitGetAsEntry: () => entry(false),
  }) as DataTransferItem;
const folderItem = () =>
  ({
    kind: "file",
    getAsFile: () => new File([], "folder"),
    webkitGetAsEntry: () => entry(true),
  }) as unknown as DataTransferItem;
const textItem = () => ({ kind: "string" }) as DataTransferItem;
const receive = (...items: DataTransferItem[]) =>
  receivedFile({ items: items as unknown as DataTransferItemList });

const first = new File(["1"], "first.exe");
const second = new File(["2"], "second.exe");

const paste = (text: string | undefined, ...items: DataTransferItem[]) =>
  pastedFile({
    types: text === undefined ? ["Files"] : ["text/plain", "Files"],
    items: items as unknown as DataTransferItemList,
    getData: () => text ?? "",
  });

describe("pastedFile", () => {
  test("takes a copied file", () => {
    expect(paste(undefined, fileItem(first))).toEqual({ file: first, skipped: 0 });
  });

  test("leaves text alone, even when a picture comes with it", () => {
    expect(paste("Sales in May", textItem(), fileItem(first))).toBeUndefined();
  });

  test.each([
    ["its name", "first.exe"],
    ["its path", "/home/a/first.exe"],
    ["the names of all copied files", "first.exe\rsecond.exe"],
  ])("takes a copied file that comes with %s as text", (_what, text) => {
    expect(paste(text, textItem(), fileItem(first))).toEqual({ file: first, skipped: 0 });
  });
});

describe("receivedFile", () => {
  test("takes one file", () => {
    expect(receive(fileItem(first))).toEqual({ file: first, skipped: 0 });
  });

  test("takes the first of several and counts the rest", () => {
    expect(receive(fileItem(first), fileItem(second))).toEqual({ file: first, skipped: 1 });
  });

  test("asks for a file when given only a folder", () => {
    expect(receive(folderItem())).toEqual({ problem: "folder" });
  });

  test("prefers a file over a folder", () => {
    expect(receive(folderItem(), fileItem(first))).toEqual({ file: first, skipped: 1 });
  });

  test("ignores dragged text", () => {
    expect(receive(textItem())).toBeUndefined();
  });
});
