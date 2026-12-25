import { createHash } from "node:crypto";

const sample = (contents: string) => {
  const digest = (algorithm: string) => createHash(algorithm).update(contents).digest("hex");
  return { contents, md5: digest("md5"), sha1: digest("sha1"), sha256: digest("sha256") };
};

export const samples = {
  unknown: sample("exochange test: nobody has seen this"),
  flagged: sample("exochange test: an antivirus flags this"),
  published: sample("exochange test: this is published software"),
  slow: sample("exochange test: the malware list answers too late"),
};

const PE_HEADER = 0x80;
const OPTIONAL_HEADER = PE_HEADER + 24;
const OPTIONAL_HEADER_SIZE = 240;
const SECTION_TABLE = OPTIONAL_HEADER + OPTIONAL_HEADER_SIZE;
const FILE_ALIGNMENT = 0x200;
const MEMORY_ALIGNMENT = 0x1000;

function pseudoRandomBytes(length: number): Buffer {
  const bytes = Buffer.alloc(length);
  let state = 2_463_534_242;
  for (let offset = 0; offset + 4 <= length; offset += 4) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    bytes.writeInt32LE(state | 0, offset);
  }
  return bytes;
}

export function windowsProgram(megabytes: number): Buffer {
  const codeSize = megabytes * 2 ** 20 - FILE_ALIGNMENT;
  const headers = Buffer.alloc(FILE_ALIGNMENT);
  headers.write("MZ", 0, "latin1");
  headers.writeUInt32LE(PE_HEADER, 0x3c);
  headers.write("PE\0\0", PE_HEADER, "latin1");
  headers.writeUInt16LE(0x8664, PE_HEADER + 4);
  headers.writeUInt16LE(1, PE_HEADER + 6);
  headers.writeUInt16LE(OPTIONAL_HEADER_SIZE, PE_HEADER + 20);
  headers.writeUInt16LE(0x22, PE_HEADER + 22);
  headers.writeUInt16LE(0x20b, OPTIONAL_HEADER);
  headers.writeUInt32LE(codeSize, OPTIONAL_HEADER + 4);
  headers.writeUInt32LE(MEMORY_ALIGNMENT, OPTIONAL_HEADER + 16);
  headers.writeUInt32LE(MEMORY_ALIGNMENT, OPTIONAL_HEADER + 20);
  headers.writeBigUInt64LE(0x1_4000_0000n, OPTIONAL_HEADER + 24);
  headers.writeUInt32LE(MEMORY_ALIGNMENT, OPTIONAL_HEADER + 32);
  headers.writeUInt32LE(FILE_ALIGNMENT, OPTIONAL_HEADER + 36);
  headers.writeUInt16LE(6, OPTIONAL_HEADER + 48);
  headers.writeUInt32LE(codeSize + 2 * MEMORY_ALIGNMENT, OPTIONAL_HEADER + 56);
  headers.writeUInt32LE(FILE_ALIGNMENT, OPTIONAL_HEADER + 60);
  headers.writeUInt16LE(3, OPTIONAL_HEADER + 68);
  headers.writeUInt32LE(16, OPTIONAL_HEADER + 108);
  headers.write(".text", SECTION_TABLE, "latin1");
  headers.writeUInt32LE(codeSize, SECTION_TABLE + 8);
  headers.writeUInt32LE(MEMORY_ALIGNMENT, SECTION_TABLE + 12);
  headers.writeUInt32LE(codeSize, SECTION_TABLE + 16);
  headers.writeUInt32LE(FILE_ALIGNMENT, SECTION_TABLE + 20);
  headers.writeUInt32LE(0x6000_0020, SECTION_TABLE + 36);
  return Buffer.concat([headers, pseudoRandomBytes(codeSize)]);
}
