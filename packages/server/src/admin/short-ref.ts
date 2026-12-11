// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The short reference of a group (REQ-ADM-021): the first characters of the lower-case Crockford base32 of the random part of the group's ID, at least 4,
// more only where two groups of the org share the prefix. Computed at render from the IDs; never stored.
const CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz";
export const SHORT_REF_MIN = 4;

/** The random part of a group ID as 10 base32 characters: its last 48 bits, which are random in a UUID of version 4 and of version 7 alike, never a time prefix. */
export function randomPartBase32(id: string): string {
  let value = BigInt(`0x${id.replace(/-/g, "").slice(-12)}`);
  let out = "";
  for (let i = 0; i < 10; i++) {
    out = (CROCKFORD[Number(value & 31n)] as string) + out;
    value >>= 5n;
  }
  return out;
}

/** The short references of the org's groups, by ID: 4 characters, longer only where needed to tell two groups apart. */
export function shortRefs(ids: readonly string[]): Map<string, string> {
  const full = new Map(ids.map((id) => [id, randomPartBase32(id)]));
  const out = new Map<string, string>();
  for (const [id, b32] of full) {
    let n = SHORT_REF_MIN;
    while (n < b32.length && [...full].some(([other, o]) => other !== id && o.startsWith(b32.slice(0, n)))) n++;
    out.set(id, b32.slice(0, n));
  }
  return out;
}
