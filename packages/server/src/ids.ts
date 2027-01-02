// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";

/** Prefixes of the identifiers the server mints. Opaque to clients (REQ-ITEM-002). */
export const ID_PREFIXES = { scope: "sc_", item: "it_", version: "iv_", dataKey: "dk_", readAudit: "ra_", readAuditKey: "rk_", deleteLink: "c_" } as const;

// Crockford base32 (no i, l, o, u), lower case: IDs are compared as sent and never case-folded.
const ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz";

/**
 * The one minting function for item, version, scope, data key and read audit IDs: a prefix plus 26 lower-case Crockford base32 characters, 130 random bits from
 * the CSPRNG, nothing derived from a counter, a name or the time (REQ-ITEM-003: at least 122 random bits, REQ-CRYPT-015).
 */
export function mintId(prefix: string): string {
  const bytes = randomBytes(17); // 136 bits, the first 130 used
  let bits = 0n;
  for (const b of bytes) bits = (bits << 8n) | BigInt(b);
  bits >>= 6n; // keep the top 130 bits
  let out = "";
  for (let i = 25; i >= 0; i--) out += ALPHABET[Number((bits >> BigInt(i * 5)) & 31n)];
  return prefix + out;
}
