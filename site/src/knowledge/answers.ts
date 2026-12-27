export const answers = [
  {
    level: "malicious",
    name: "Malicious",
    meaning: "There is strong evidence that this file is malware.",
    fires:
      "A rule written for one known malware family matches the file or something inside it, or YARAify reports such a match for exactly this file.",
  },
  {
    level: "suspicious",
    name: "Suspicious",
    meaning: "The file does something malware often does, or an antivirus has flagged it before.",
    fires:
      "One strong sign is enough, or three weak ones together. Honest programs can look like this too, so it's a warning and not a proof.",
  },
  {
    level: "no-known-threats",
    name: "No known threats found",
    meaning:
      "We looked inside the file and found nothing that points to malware. That doesn't prove it is safe.",
    fires:
      "New malware can give the same answer, because no list and no rule knows it yet. If the file came as a surprise, leave it closed.",
  },
  {
    level: "not-analyzed",
    name: "Couldn't analyze",
    meaning: "We couldn't look inside the file, or only into part of it.",
    fires:
      "The type isn't supported, it's locked with a password, it's too big, or a check stopped early. We say so and don't guess.",
  },
];
