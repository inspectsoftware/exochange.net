declare global {
  interface Navigator {
    readonly deviceMemory?: number;
  }
}

type Device = { memoryGigabytes?: number | undefined; coarsePointer: boolean };

const MEGABYTE = 1024 ** 2;
const COMPUTER_MEMORY_GIGABYTES = 4;

export const DEPTH_LIMIT_BYTES = { computer: 100 * MEGABYTE, phone: 32 * MEGABYTE };

export function depthLimit({ memoryGigabytes, coarsePointer }: Device): number {
  const littleMemory = memoryGigabytes !== undefined && memoryGigabytes < COMPUTER_MEMORY_GIGABYTES;
  return coarsePointer || littleMemory ? DEPTH_LIMIT_BYTES.phone : DEPTH_LIMIT_BYTES.computer;
}

export const thisDevice = (): Device => ({
  memoryGigabytes: navigator.deviceMemory,
  coarsePointer: matchMedia("(pointer: coarse)").matches,
});
