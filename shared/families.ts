export const familyKinds = ["stealer", "remote-access", "loader", "ransomware"] as const;
export type FamilyKind = (typeof familyKinds)[number];

export const families = {
  lumma: { name: "Lumma", kind: "stealer", attack: ["S1213"] },
  redline: { name: "RedLine", kind: "stealer", attack: ["S1240"] },
  vidar: { name: "Vidar", kind: "stealer", attack: ["S9050"] },
  stealc: { name: "StealC", kind: "stealer", attack: [] },
  raccoon: { name: "Raccoon", kind: "stealer", attack: ["S1148"] },
  rhadamanthys: { name: "Rhadamanthys", kind: "stealer", attack: [] },
  "agent-tesla": { name: "Agent Tesla", kind: "stealer", attack: ["S0331"] },
  formbook: { name: "FormBook / XLoader", kind: "stealer", attack: ["S1207"] },
  asyncrat: { name: "AsyncRAT", kind: "remote-access", attack: ["S1087"] },
  remcos: { name: "Remcos", kind: "remote-access", attack: ["S0332"] },
  njrat: { name: "njRAT", kind: "remote-access", attack: ["S0385"] },
  quasar: { name: "Quasar", kind: "remote-access", attack: ["S0262"] },
  dcrat: { name: "DCRat", kind: "remote-access", attack: ["S9017"] },
  xworm: { name: "XWorm", kind: "remote-access", attack: [] },
  socgholish: { name: "SocGholish", kind: "loader", attack: ["S1124"] },
  gootloader: { name: "Gootloader", kind: "loader", attack: ["S1138"] },
  "smoke-loader": { name: "Smoke Loader", kind: "loader", attack: ["S0226"] },
  amadey: { name: "Amadey", kind: "loader", attack: ["S1025"] },
  bumblebee: { name: "Bumblebee", kind: "loader", attack: ["S1039"] },
  latrodectus: { name: "Latrodectus", kind: "loader", attack: ["S1160"] },
  emotet: { name: "Emotet", kind: "loader", attack: ["S0367"] },
  qakbot: { name: "QakBot", kind: "loader", attack: ["S0650"] },
  lockbit: { name: "LockBit", kind: "ransomware", attack: ["S1199", "S1202"] },
  akira: { name: "Akira", kind: "ransomware", attack: ["S1129", "S1194"] },
  clop: { name: "Clop", kind: "ransomware", attack: ["S0611"] },
} as const satisfies Record<string, { name: string; kind: FamilyKind; attack: readonly string[] }>;

export type FamilySlug = keyof typeof families;
export const familySlugs = Object.keys(families) as FamilySlug[];

export const guides = {
  "password-stealer": "stealer",
  "remote-access": "remote-access",
  ransomware: "ransomware",
  "something-installed": "loader",
} as const satisfies Record<string, FamilyKind>;

export type GuideSlug = keyof typeof guides;
export const guideSlugs = Object.keys(guides) as GuideSlug[];

export const guideFor = (kind: FamilyKind): GuideSlug =>
  guideSlugs.find((slug) => guides[slug] === kind) ?? "something-installed";
