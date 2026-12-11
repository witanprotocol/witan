// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Setup codes (REQ-CRYPT-111 item 12, REQ-PRIN-029). The value, its stored form and its expiry; the mutations that issue, replace, cancel and void a code
// inside the locked read, change and seal of the person record (`changeWithin` on an admin transaction, `changeRecord` on the setup page and the deferred
// void); and the class M count of failed setup attempts (item 12.2, Cass I3), which starts again, with the setup counter and its wait (#316), only in the
// transaction of a sealed change that issues, replaces or cancels a code, or completes setup. Nothing here logs, throws or returns a code except `newSetupCode` and `issueSetupCode`, whose caller
// shows it once (REQ-PRIN-029 item 2).
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { PoolClient } from "pg";
import { lp } from "../crypto/encoding.js";
import type { PersonHandle } from "../directory/types.js";
import { hasPassword, type PersonRecord } from "./record.js";
import { CROCKFORD, normaliseRecoveryCode } from "./recovery.js";

/** REQ-CRYPT-111 item 12.3: the declared lifetime (the RECOMMENDED 72 hours) and the most the server may declare. */
export const SETUP_CODE_LIFETIME_MS = 72 * 3600 * 1000;
export const SETUP_CODE_MAX_LIFETIME_MS = 7 * 24 * 3600 * 1000;
/** REQ-PRIN-029 item 4.3: the failed setup attempts at which the current code is voided (at most 10). */
export const SETUP_VOID_AFTER = 10;

const LABEL = "witan/v1/setup-code";
const CODE_CHARS = 16;

/** Refusals of a setup code mutation; the change is rolled back. The message carries only the reason. */
export class SetupRefused extends Error {
  constructor(readonly why: "has_password" | "has_factor") {
    super(`refused: ${why}`);
  }
}

/** A new code: 80 random bits as 16 Crockford base32 characters (`code`), and the same in four groups of four (`display`) (item 12.1). */
export function newSetupCode(): { code: string; display: string } {
  const b = randomBytes(10);
  let bits = 0n;
  for (const x of b) bits = (bits << 8n) | BigInt(x);
  b.fill(0);
  let code = "";
  for (let i = CODE_CHARS - 1; i >= 0; i--) code += CROCKFORD[Number((bits >> BigInt(i * 5)) & 31n)];
  return { code, display: `${code.slice(0, 4)}-${code.slice(4, 8)}-${code.slice(8, 12)}-${code.slice(12, 16)}` };
}

/** The stored form of a code (item 12.2), hex, over the code normalised as a recovery code is (item 8). Input that is not a code hashes a fixed string. */
export function setupCodeHash(handle: PersonHandle, presented: string): string {
  const plain = normaliseRecoveryCode(presented) ?? "0".repeat(CODE_CHARS);
  return createHash("sha256").update(lp(LABEL)).update(lp(handle)).update(lp(plain)).digest("hex");
}

/** The pending code's hash, or null when there is none or it has expired (item 12.4: an expired code is absent). The expiry is the sealed one (item 12.3). */
export function pendingSetupCode(record: PersonRecord, now: Date): string | null {
  if (record.setupCodeHash === undefined || record.setupCodeExpiry === undefined) return null;
  return Date.parse(record.setupCodeExpiry) > now.getTime() ? record.setupCodeHash : null;
}

/**
 * Whether `presented` is the record's pending code, compared in constant time (item 12.4). The comparison runs whether or not a code is pending or the input
 * is well formed, so the work does not say which.
 */
export function setupCodeMatches(record: PersonRecord, handle: PersonHandle, presented: string, now: Date): boolean {
  const pending = pendingSetupCode(record, now);
  const want = Buffer.from(setupCodeHash(handle, presented), "hex");
  const got = Buffer.from(pending ?? "0".repeat(64), "hex");
  return timingSafeEqual(got, want) && pending !== null && normaliseRecoveryCode(presented) !== null;
}

/**
 * Starts the count of failed setup attempts again, and the setup counter with its wait (REQ-PRIN-029 item 4.3, #316: a new code is never held back by a
 * guesser's wait), on the record's transaction (the guard row comes after the record row in the lock order). The password counter and the source keep theirs.
 */
async function resetSetupFailures(tx: Pick<PoolClient, "query">, handle: PersonHandle): Promise<void> {
  await tx.query("select set_config('witan.guard', '1', true)");
  await tx.query("update account_guard set setup_failures = 0, su_failures = 0, su_wait_until = null, su_reservation = null where subject = $1", [handle]);
}

/**
 * Issues a code for an account awaiting setup, replacing a pending one (REQ-PRIN-029 items 2 and 3), decided from the opened record inside the locked change.
 * Refuses an account whose record holds a password or any second factor. Returns the code to show once, and whether it replaced one.
 */
export async function issueSetupCode(
  record: PersonRecord,
  tx: Pick<PoolClient, "query">,
  handle: PersonHandle,
  now: Date,
): Promise<{ display: string; change: "issued" | "replaced" }> {
  if (hasPassword(record)) throw new SetupRefused("has_password");
  if (record.totp !== null || record.passkeys.length > 0 || record.pendingTotp !== null || record.recoveryHashes.length > 0) throw new SetupRefused("has_factor");
  const change = pendingSetupCode(record, now) !== null ? "replaced" : "issued";
  const c = newSetupCode();
  record.setupCodeHash = setupCodeHash(handle, c.code);
  record.setupCodeExpiry = new Date(now.getTime() + SETUP_CODE_LIFETIME_MS).toISOString();
  await resetSetupFailures(tx, handle);
  return { display: c.display, change };
}

/** Cancels the pending code (REQ-PRIN-029 item 2). True when the record held one (an expired one included); false changes nothing but the generation. */
export async function cancelSetupCode(record: PersonRecord, tx: Pick<PoolClient, "query">, handle: PersonHandle): Promise<boolean> {
  if (record.setupCodeHash === undefined) return false;
  delete record.setupCodeHash;
  delete record.setupCodeExpiry;
  await resetSetupFailures(tx, handle);
  return true;
}

/**
 * The deferred void (item 12.4): removes a code still held while the count of failed setup attempts is at or above the number, read under the record lock.
 * True when it removed one; the caller writes `account.setup_code` `voided` on the same transaction. The count is left as it is.
 */
export async function voidSetupCode(record: PersonRecord, tx: Pick<PoolClient, "query">, handle: PersonHandle): Promise<boolean> {
  if (record.setupCodeHash === undefined) return false;
  await tx.query("select set_config('witan.guard', '1', true)");
  const { rows } = await tx.query<{ n: number }>("select setup_failures as n from account_guard where subject = $1", [handle]);
  if ((rows[0]?.n ?? 0) < SETUP_VOID_AFTER) return false;
  delete record.setupCodeHash;
  delete record.setupCodeExpiry;
  return true;
}

/** The completing change found the code gone, replaced, expired or voided, or a password already set: the one response, nothing written (Cass N3). */
export class SetupLost extends Error {
  constructor() {
    super("setup did not complete");
  }
}

/**
 * Completion (REQ-PRIN-029 item 5, REQ-CRYPT-111 item 12.4) on the record held locked: the presented code is checked again against the sealed hash and
 * expiry and the count read under the lock, then the password is set, the code removed, and every count of the account starts again with the disable of
 * REQ-SEC-062 item 3 cleared (#277 item 8), all on this transaction. Throws `SetupLost` when anything no longer holds.
 */
export async function completeSetup(
  record: PersonRecord,
  tx: Pick<PoolClient, "query">,
  handle: PersonHandle,
  presented: string,
  next: { hash: string; long: boolean },
  now: Date,
): Promise<void> {
  if (hasPassword(record) || !setupCodeMatches(record, handle, presented, now)) throw new SetupLost();
  await tx.query("select set_config('witan.guard', '1', true)");
  const { rows } = await tx.query<{ n: number }>("select setup_failures as n from account_guard where subject = $1 for update", [handle]);
  if ((rows[0]?.n ?? 0) >= SETUP_VOID_AFTER) throw new SetupLost();
  delete record.setupCodeHash;
  delete record.setupCodeExpiry;
  record.passwordHash = next.hash;
  record.passwordLong = next.long;
  record.passwordEpoch = 1;
  await tx.query(
    `update account_guard set pw_failures = 0, pw_wait_until = null, pw_disabled = false, pw_cap_reservation = null, pw_cap_at = null, pw_longest_wait = false,
            setup_failures = 0, su_failures = 0, su_wait_until = null, su_reservation = null, updated_at = $2
      where subject = $1`,
    [handle, now],
  );
}
