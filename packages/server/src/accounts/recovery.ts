// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Recovery codes (REQ-SEC-077 items 1 and 2, REQ-CRYPT-111 item 8). A set holds 10 codes of 80 random bits each, shown as 16 Crockford base32 characters in
// four groups of four. Only the hashes are stored, inside the sealed person record: SHA-256 over the length-prefixed label, person handle and normalised
// code. A presented code is compared with every unused hash in constant time and no comparison is skipped after a match. A code is shown only on the page
// that issues it; nothing here logs, throws or returns a code except `newRecoverySet`, which hands it to the one caller that renders it.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { lp } from "../crypto/encoding.js";

export const RECOVERY_SET_SIZE = 10;
/** Crockford base32: no I, L, O or U. */
export const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const LABEL = "witan/v1/recovery-code";
const CODE_CHARS = 16;
const CODE_BYTES = 10;

/** The 16 characters of 10 random bytes, five bits each, most significant first. */
function newPlain(): string {
  const b = randomBytes(CODE_BYTES);
  let bits = 0n;
  for (const x of b) bits = (bits << 8n) | BigInt(x);
  let out = "";
  for (let i = CODE_CHARS - 1; i >= 0; i--) out += CROCKFORD[Number((bits >> BigInt(i * 5)) & 31n)];
  b.fill(0);
  return out;
}

const groups = (plain: string): string => `${plain.slice(0, 4)}-${plain.slice(4, 8)}-${plain.slice(8, 12)}-${plain.slice(12, 16)}`;

/** The code as the hash sees it, or `null` when what was typed is not a code: separators and spaces removed, upper case, I and L read as 1, O as 0. */
export function normaliseRecoveryCode(input: string): string | null {
  const plain = input.replace(/[\s-]/g, "").toUpperCase().replace(/[IL]/g, "1").replace(/O/g, "0");
  return new RegExp(`^[${CROCKFORD}]{${CODE_CHARS}}$`).test(plain) ? plain : null;
}

/** The stored form of a normalised code (REQ-CRYPT-111 item 8), hex. */
export const hashCode = (handle: string, normalised: string): string => createHash("sha256").update(lp(LABEL)).update(lp(handle)).update(lp(normalised)).digest("hex");

export interface RecoverySet {
  /** The codes to show once, in four groups of four. */
  codes: string[];
  /** The hashes to store, in the same order. */
  hashes: string[];
}

export function newRecoverySet(handle: string): RecoverySet {
  const plains = new Set<string>();
  while (plains.size < RECOVERY_SET_SIZE) plains.add(newPlain());
  const list = [...plains];
  return { codes: list.map(groups), hashes: list.map((p) => hashCode(handle, p)) };
}

/**
 * The index of the unused hash a presented code matches, or -1. Every hash is compared in constant time and the loop does not stop at a match; a code
 * that is not even well formed is compared as a code that matches nothing, so the work does not tell the two apart.
 */
export function matchCode(unusedHashes: readonly string[], handle: string, presented: string): number {
  const plain = normaliseRecoveryCode(presented);
  const want = Buffer.from(hashCode(handle, plain ?? "0".repeat(CODE_CHARS)), "hex");
  let found = -1;
  unusedHashes.forEach((h, i) => {
    const got = Buffer.from(h, "hex");
    if (got.length === want.length && timingSafeEqual(got, want) && plain !== null && found === -1) found = i;
  });
  return found;
}
