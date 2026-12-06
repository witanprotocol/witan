// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TOTP (RFC 6238, HMAC-SHA-1, 6 digits, 30 seconds; REQ-SEC-073 items 1 and 2). Pure functions plus the one guarded statement that advances the last
// accepted step. The secret is base64url of at least 20 random bytes, held only inside the sealed person record.
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { PoolClient } from "pg";

export const STEP_SECONDS = 30;
export const DIGITS = 6;
/** Steps t-1, t and t+1 are accepted (one step of clock drift either way). */
export const STEP_WINDOW = 1;
export const SECRET_BYTES = 20;

export const newSecret = (): string => randomBytes(SECRET_BYTES).toString("base64url");
export const stepAt = (ms: number): number => Math.floor(ms / 1000 / STEP_SECONDS);

/** The 6-digit code of one step (RFC 4226 dynamic truncation). */
export function codeFor(secret: Buffer, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", secret).update(counter).digest();
  const offset = (mac[19] as number) & 0x0f;
  const bin = (((mac[offset] as number) & 0x7f) << 24) | ((mac[offset + 1] as number) << 16) | ((mac[offset + 2] as number) << 8) | (mac[offset + 3] as number);
  return String(bin % 10 ** DIGITS).padStart(DIGITS, "0");
}

/** Code text as a person types it: digits only, with spaces dropped. `null` when it is not six digits. */
export function normaliseCode(input: string): string | null {
  const c = input.replace(/\s/g, "");
  return /^\d{6}$/.test(c) ? c : null;
}

/**
 * The step a code matches, or null. Only steps in [t-1, t+1] and strictly after `lastStep` count, so a code is never accepted twice and an earlier
 * step's code is refused once a later one was accepted. Every candidate is compared in constant time and none is skipped after a match.
 */
export function matchTotp(secretB64url: string, rawCode: string, nowMs: number, lastStep: number | null): number | null {
  const code = normaliseCode(rawCode);
  const secret = Buffer.from(secretB64url, "base64url");
  const t = stepAt(nowMs);
  let accepted: number | null = null;
  for (let step = t - STEP_WINDOW; step <= t + STEP_WINDOW; step++) {
    const want = Buffer.from(codeFor(secret, step));
    const got = Buffer.from(code ?? "000000");
    const equal = timingSafeEqual(want, got) && code !== null;
    if (equal && (lastStep === null || step > lastStep) && accepted === null) accepted = step;
  }
  secret.fill(0);
  return accepted;
}

/**
 * Advances the account's last accepted step in one statement: zero rows updated means the step was already used (or an earlier one), which is a failure,
 * never a success (Kai PN5, Cass PI2). Two parallel verifications of one code serialise on the row lock and exactly one gets a row.
 */
export async function advanceStep(db: Pick<PoolClient, "query">, subject: string, step: number): Promise<boolean> {
  const r = await db.query("update account_guard set totp_last_step = $2 where subject = $1 and (totp_last_step is null or totp_last_step < $2)", [subject, step]);
  return (r.rowCount ?? 0) === 1;
}

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** RFC 4648 base32 of bytes, upper case, without padding: the form an authenticator app takes in the `secret` of an `otpauth://` URI. */
export function toBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

/** The URI an authenticator app reads (issuer and account name only: never the person handle or the org ID; REQ-CRYPT-111 item 6). */
export function otpauthUri(secretB64url: string, accountName: string, issuer = "Witan"): string {
  const secret = toBase32(Buffer.from(secretB64url, "base64url"));
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(accountName)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=${DIGITS}&period=${STEP_SECONDS}`;
}
