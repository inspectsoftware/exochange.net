import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { FamilySlug, GuideSlug } from "../../shared/families.ts";

export const MARKUP = '<img src="x" onerror="alert(1)"> & <b>bold</b>';
export const REGISTRY_KEY = String.raw`HKCU\Software\Sample\AnExampleValueThatIsLongerThanTheScreenOfAPhone`;
export const COMMAND = "sample.exe --quiet";
export const OLD_REVIEW = "2020-01-01";
export const today = new Date().toISOString().slice(0, 10);

const claim = (text: string, ...sources: string[]) => ({ text, sources });

const sources = [
  {
    id: "vendor",
    title: "How the sample family works",
    publisher: "Example Security",
    url: "https://example.org/vendor",
    published: "2025-05-21",
    kind: "vendor",
  },
  {
    id: "police",
    title: "Joint advisory on the sample family",
    publisher: "Example Police",
    url: "https://example.org/police",
    published: "2024",
    kind: "government",
  },
  {
    id: "attack",
    title: "Software entry",
    publisher: "MITRE ATT&CK",
    url: "https://example.org/attack",
    kind: "attack",
  },
];

const family = (slug: FamilySlug, reviewed: string | null, papers: string[] = []) => ({
  slug,
  aliases: ["SampleAliasWithAVeryLongNameThatCannotBreakAnywhereByItself"],
  oneLine: "A sample family that exists only to test how the pages are built.",
  firstSeen: { year: 2022, sources: ["vendor"] },
  status: {
    short: "Disrupted, November 2026",
    ...claim("Still sold and still active when this sample was written.", "police"),
  },
  whatItIs: [claim(`A sample claim that contains markup: ${MARKUP}`, "vendor", "attack")],
  howItGetsIn: [
    claim("Through a sample download page that looks like the real one.", "vendor"),
    claim("Through a sample message with a file attached to it.", "police"),
  ],
  whatItDoes: [
    claim("Copies sample passwords from a sample browser profile.", "vendor", "police"),
    claim("Sends what it found to a sample server and stops.", "attack"),
  ],
  researcher: [
    {
      heading: "Delivery",
      claims: [
        claim("The loader decrypts the payload in memory before running it.", "vendor"),
        claim(`It starts from \`${REGISTRY_KEY}\` and shows \`<b>${COMMAND}</b>\`.`, "vendor"),
      ],
    },
    {
      heading: "Command and control",
      claims: [claim("Traffic is an HTTPS POST request with a multipart body.", "attack")],
    },
  ],
  techniques: [
    {
      id: "T1555.003",
      name: "Credentials from Web Browsers",
      use: "Reads the login database of each browser profile it finds.",
      sources: ["attack"],
    },
  ],
  papers,
  sources,
  drafted: "2026-01-15",
  reviewed,
});

const guide = (slug: GuideSlug, title: string) => ({
  slug,
  title,
  summary: "What to do in the first minutes, today and in the days after that.",
  now: [
    {
      text: "Disconnect the computer from the internet and leave it on.",
      why: "The program can't send anything more without a connection.",
      sources: ["police"],
    },
    { text: "Take another device that never opened the file.", sources: [] },
  ],
  today: [
    { text: "Change the password of your email account first.", sources: ["police", "vendor"] },
    { text: "Call your bank if a card was saved in the browser.", sources: ["vendor"] },
  ],
  later: [{ text: "Install Windows again from fresh installation media.", sources: ["vendor"] }],
  mistakes: [
    "Don't type new passwords on the infected computer.",
    "Don't pay anyone who calls you and offers to fix it.",
  ],
  help: [
    { name: "Sample hotline", what: "Answers questions all day.", url: "https://example.org/a" },
    { name: "Sample police", what: "Takes reports about crime.", url: "https://example.org/b" },
  ],
  sources,
  drafted: "2026-01-15",
  reviewed: null,
});

type PaperDetails = {
  year: number;
  topics: string[];
  families: FamilySlug[];
  authors?: string[];
};

const paper = (id: string, title: string, details: PaperDetails) => ({
  id,
  title,
  authors: ["Ada Example", "Grace Sample"],
  publisher: "Example Conference",
  url: `https://example.org/papers/${id}`,
  summary: "Shows with sample data how the technique works in practice.",
  ...details,
});

type Entry = Record<string, unknown>;
export type SiteContent = Record<"families" | "guides" | "papers", Record<string, Entry>>;

export const siteContent = (): SiteContent => ({
  families: {
    lumma: family("lumma", null, ["stealer-study"]),
    remcos: family("remcos", today),
    emotet: family("emotet", OLD_REVIEW),
    lockbit: family("lockbit", null),
    rhadamanthys: family("rhadamanthys", null),
  },
  guides: {
    "password-stealer": guide("password-stealer", "My passwords may be stolen"),
    ransomware: guide("ransomware", "My files are locked"),
  },
  papers: {
    "stealer-study": paper("stealer-study", "A Study of Stealers", {
      year: 2025,
      topics: ["Stealers", "C2 & networks"],
      families: ["lumma", "clop"],
    }),
    "early-theory": paper("early-theory", "An Early Theory of Viruses", {
      year: 1984,
      topics: ["Theory"],
      families: [],
      authors: ["The Example Research Team For Very Early Theories", "Ada Example"],
    }),
  },
});

export type Build = { folder: string; failed: boolean; output: string };

export async function buildSite(content: SiteContent): Promise<Build> {
  const workFolder = mkdtempSync(join(tmpdir(), "exochange-pages-"));
  const contentFolder = join(workFolder, "content");
  for (const [kind, entries] of Object.entries(content)) {
    mkdirSync(join(contentFolder, kind), { recursive: true });
    for (const [name, entry] of Object.entries(entries)) {
      writeFileSync(join(contentFolder, kind, `${name}.json`), JSON.stringify(entry));
    }
  }
  const folder = join(workFolder, "site");
  const builder = spawn(process.execPath, ["tests/e2e/build-site.ts", contentFolder, folder]);
  const said: string[] = [];
  for (const stream of [builder.stdout, builder.stderr]) {
    stream.on("data", (chunk: Buffer) => said.push(chunk.toString()));
  }
  const exitCode = await new Promise<number | null>((resolve) => {
    builder.on("close", resolve);
  });
  return { folder, failed: exitCode !== 0, output: said.join("") };
}
