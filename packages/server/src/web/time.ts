// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Times for people (final review U7, U8): a day, a month name and a time of day, with the time zone named. The server knows no time zone of the person, so it says UTC, here and on every admin page.
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"] as const;

/** "7 December 2026 at 07:13 UTC", with a no-break space before "UTC" so the zone never sits alone on a line. */
export function whenText(d: Date): string {
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mm = String(d.getUTCMinutes()).padStart(2, "0");
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()} at ${hh}:${mm}\u00a0UTC`;
}

/** "6 December", and "6 December 2025" for a day in another year than now. */
export function dateText(d: Date, now: Date): string {
  return d.getUTCFullYear() === now.getUTCFullYear() ? dayText(d) : `${dayText(d)} ${d.getUTCFullYear()}`;
}

/** "6 December": the day of a list row (Uma F11). */
export function dayText(d: Date): string {
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]}`;
}
