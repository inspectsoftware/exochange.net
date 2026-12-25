type HashSearch = { found: string } | { problem: "none" | "several" };

const HASH_LENGTHS = new Set([32, 40, 64]);

export function findHash(text: string): HashSearch {
  const words = text.toLowerCase().match(/[0-9a-z]+/g) ?? [];
  const hashes = new Set(
    words.filter((word) => HASH_LENGTHS.has(word.length) && /^[0-9a-f]+$/.test(word)),
  );
  const [first] = hashes;
  if (first === undefined) return { problem: "none" };
  return hashes.size === 1 ? { found: first } : { problem: "several" };
}
