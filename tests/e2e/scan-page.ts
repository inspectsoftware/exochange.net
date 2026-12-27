import { test as base, expect, type Page, type Request } from "@playwright/test";
import { axe } from "./axe.ts";

type Upload = { name: string; contents: string };
type Sent = { method: string; url: string; headers: string; body: string | null };

export const START_TITLE = "Do not open that file.";
const QUIET_MS = 500;

const isReadFromMemory = (url: string) => url.startsWith("blob:");

export class ScanPage {
  readonly page: Page;
  readonly sent: Sent[] = [];
  readonly complaints: string[] = [];
  private readonly loading = new Set<Request>();
  private lastLoaded = 0;

  constructor(page: Page) {
    this.page = page;
    page.on("request", (request) => {
      if (isReadFromMemory(request.url())) return;
      this.loading.add(request);
      this.sent.push({
        method: request.method(),
        url: request.url(),
        headers: JSON.stringify(request.headers()),
        body: request.postData(),
      });
    });
    const loaded = (request: Request) => {
      this.loading.delete(request);
      this.lastLoaded = Date.now();
    };
    page.on("requestfinished", loaded);
    page.on("requestfailed", loaded);
    page.on("pageerror", (error) => this.complaints.push(error.message));
    page.on("console", (message) => {
      if (message.type() === "error") this.complaints.push(message.text());
    });
  }

  async open() {
    await this.page.goto("/");
    await expect(this.page.getByLabel("Choose a file")).toBeAttached();
    await this.everythingLoaded();
  }

  async everythingLoaded() {
    const asked = Date.now();
    const quietFor = () => Date.now() - Math.max(asked, this.lastLoaded);
    await expect.poll(() => this.loading.size === 0 && quietFor() > QUIET_MS).toBe(true);
  }

  async touchPicker() {
    await this.page.getByLabel("Choose a file").focus();
    await this.everythingLoaded();
  }

  async choose({ name, contents }: Upload) {
    await this.page.getByLabel("Choose a file").setInputFiles({
      name,
      mimeType: "application/octet-stream",
      buffer: Buffer.from(contents),
    });
  }

  async drop(...uploads: Upload[]) {
    const transfer = await this.page.evaluateHandle((files) => {
      const data = new DataTransfer();
      for (const { name, contents } of files) data.items.add(new File([contents], name));
      return data;
    }, uploads);
    await this.page.dispatchEvent("body", "drop", { dataTransfer: transfer });
  }

  async dropFolder() {
    const transfer = await this.page.evaluateHandle(() => {
      const isDirectory = { isDirectory: true } as FileSystemEntry;
      DataTransferItem.prototype.webkitGetAsEntry = () => isDirectory;
      const data = new DataTransfer();
      data.items.add(new File([], "Documents"));
      return data;
    });
    await this.page.dispatchEvent("body", "drop", { dataTransfer: transfer });
  }

  async paste(target: string, { file, text }: { file?: Upload; text?: string }) {
    await this.page.locator(target).evaluate(
      (element, clip) => {
        const clipboardData = new DataTransfer();
        if (clip.file) clipboardData.items.add(new File([clip.file.contents], clip.file.name));
        if (clip.text) clipboardData.setData("text/plain", clip.text);
        element.dispatchEvent(new ClipboardEvent("paste", { clipboardData, bubbles: true }));
      },
      { file, text },
    );
  }

  async dropFileOfSize(name: string, megabytes: number) {
    const transfer = await this.page.evaluateHandle(
      ([fileName, count]) => {
        const megabyte = new Blob([new Uint8Array(2 ** 20)]);
        const data = new DataTransfer();
        data.items.add(new File(Array(count).fill(megabyte), fileName));
        return data;
      },
      [name, megabytes] as const,
    );
    await this.page.dispatchEvent("body", "drop", { dataTransfer: transfer });
  }

  async lookUp(text: string) {
    await this.page.getByLabel(/paste the file's fingerprint/).fill(text);
    await this.page.getByRole("button", { name: "Look up" }).click();
  }

  heading(title: string) {
    return this.page.getByRole("heading", { level: 1, name: title });
  }

  text(words: string) {
    return this.page.getByText(words).first();
  }

  bodies() {
    return this.sent.flatMap(({ method, url, body }) =>
      method === "GET" ? [] : [{ path: new URL(url).pathname, body: JSON.parse(body ?? "null") }],
    );
  }

  async expectAccessible() {
    const { violations } = await axe(this.page).analyze();
    expect(violations).toEqual([]);
    const overflow = await this.page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow).toBe(0);
  }
}

export const test = base.extend<{ scan: ScanPage }>({
  scan: async ({ page }, use) => {
    const scan = new ScanPage(page);
    await use(scan);
    expect(scan.complaints).toEqual([]);
  },
});

export { expect };
