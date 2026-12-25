const precision = {
  4: { year: "numeric" },
  7: { year: "numeric", month: "long" },
  10: { year: "numeric", month: "long", day: "numeric" },
} as const satisfies Record<number, Intl.DateTimeFormatOptions>;

const isKnownLength = (length: number): length is keyof typeof precision => length in precision;

export function readableDate(date: string): string {
  if (!isKnownLength(date.length)) throw new Error(`${date} isn't a year, month or day`);
  return new Intl.DateTimeFormat("en-US", { ...precision[date.length], timeZone: "UTC" }).format(
    new Date(date),
  );
}

const DAY_MS = 24 * 60 * 60 * 1000;
export const REVIEW_LASTS_DAYS = 180;

export const isReviewOld = (reviewed: string | null, today: Date): boolean =>
  reviewed !== null && today.getTime() - new Date(reviewed).getTime() > REVIEW_LASTS_DAYS * DAY_MS;
