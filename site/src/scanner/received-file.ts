type ReceivedFile = { file: File; skipped: number } | { problem: "folder" };

export function receivedFile(transfer: Pick<DataTransfer, "items">): ReceivedFile | undefined {
  const items = Array.from(transfer.items).filter((item) => item.kind === "file");
  if (items.length === 0) return undefined;
  const [file] = items
    .filter((item) => !item.webkitGetAsEntry()?.isDirectory)
    .flatMap((item) => item.getAsFile() ?? []);
  return file ? { file, skipped: items.length - 1 } : { problem: "folder" };
}

const isNameOf = (file: File, line: string) => line === file.name || line.endsWith(`/${file.name}`);

export function pastedFile(
  clipboard: Pick<DataTransfer, "items" | "types" | "getData">,
): ReceivedFile | undefined {
  const received = receivedFile(clipboard);
  if (!received || !clipboard.types.includes("text/plain")) return received;
  if (!("file" in received)) return undefined;
  const lines = clipboard.getData("text/plain").split(/[\r\n]+/);
  return lines.some((line) => isNameOf(received.file, line)) ? received : undefined;
}
