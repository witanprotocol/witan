// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The plaintext of the sealed person record (REQ-CRYPT-111 item 1) and its validation. Every secret is held as text inside the sealed value only.
// Format 2 (slice 2c, OI-28 option B) adds the account name, the password hash, a flag for a password of 15 code points or more, a password epoch,
// the time of a first binding and the password holds. Format 1 is the 2b shape: only the one-time upgrade reads it (`parseRecordV1`). Slice 3 amends format 2
// for an account awaiting setup (REQ-CRYPT-111 items 1 and 12): the password fields are absent until the first password is set, and the setup code hash
// and expiry are present only while a code is pending. A later amendment of format 2 adds the optional display name (REQ-PRIN-026 item 3): it is held here and
// nowhere else, so it is erased with the record and the person key. A server older than that amendment cannot open a record that holds one.
import { MAX_NAME_CHARS } from "../items/scope-names.js";

export const RECORD_FORMAT = 2;
const RECORD_FORMAT_V1 = 1;

export interface PasskeyEntry {
  /** A random server-side reference; the only name of this credential outside the record (class M tables, audit records). */
  ref: string;
  /** base64url. */
  credentialId: string;
  /** base64url COSE public key. */
  publicKey: string;
  alg: number;
  backupEligible: boolean;
  /** The name the holder gave it. */
  name: string;
  addedAt: string;
  /**
   * The time this factor's hold ends (REQ-SEC-077 item 4): set when it was bound while the hold after a recovery, an admin reset or a removal under
   * REQ-SEC-079 was running, whatever the account's role then. While it runs, a verification of this factor by an admin or a steward does not start the
   * freshness window. Absent for a factor bound before the event or with no event.
   */
  holdEndsAt?: string;
  /**
   * The time this factor's hold on password changes ends (REQ-SEC-080 items 4 and 5). Kept apart from `holdEndsAt` (the freshness hold of REQ-SEC-077
   * item 4): a first binding made with the password alone sets only this one.
   */
  passwordHoldEndsAt?: string;
}

export interface PersonRecord {
  format: number;
  /** The account name as given at creation, in NFC (REQ-CRYPT-111 item 1). Sign-in compares its key form with the one typed. */
  name: string;
  /**
   * The name colleagues see instead of "a colleague" (REQ-PRIN-026), as `checkDisplayName` cleaned it; absent when the account has none. Never used to find,
   * match or sign in an account.
   */
  displayName?: string;
  /**
   * The Argon2id hash of the password, a PHC string. The three password fields are present together or absent together (REQ-CRYPT-111 item 1): absent
   * until the setup page sets the first password (REQ-PRIN-029). A path that needs a password answers an absent one as a wrong password (item 12.6).
   */
  passwordHash?: string;
  /** Whether the password has 15 code points or more, set when the hash is made and at sign-in for an upgraded account (REQ-SEC-063). A record with the flag unset counts as shorter. */
  passwordLong?: boolean;
  /** 1 when the first password is set and at the upgrade; raised by every password set (REQ-SEC-081) and by nothing else, never by a rehash or a flag set. */
  passwordEpoch?: number;
  /** Hex of the stored form of the pending setup code (REQ-CRYPT-111 item 12.2); present with `setupCodeExpiry` while a code is pending, never with a password. */
  setupCodeHash?: string;
  /** When the pending setup code stops counting as present (item 12.3). Read only from here, never from a class M value. */
  setupCodeExpiry?: string;
  /** The latest binding made while no second factor was bound, which starts the hold of REQ-SEC-080 item 5; null when there was none. */
  firstBindingAt: string | null;
  /** Compared with the row's generation on every open; `changeRecord` writes n + 1 to both. */
  generation: number;
  /** The active TOTP secret, base64url of at least 20 random bytes, with the random reference the audit log names it by (absent on a record made before Task 12). */
  totp: { secret: string; ref?: string; holdEndsAt?: string; passwordHoldEndsAt?: string } | null;
  pendingTotp: { secret: string; expiresAt: string } | null;
  passkeys: PasskeyEntry[];
  /** base64url of 32 random bytes, made once per account. */
  webauthnUserId: string | null;
  /** Hex of the SHA-256 form of each unused recovery code (REQ-CRYPT-111 item 8). */
  recoveryHashes: string[];
  /** The time of the latest recovery, admin reset or removal under REQ-SEC-079, which the hold of REQ-SEC-077 item 4 runs from; null when there was none. */
  holdEventAt: string | null;
}

/** A record whose password fields are set (the parser guarantees all three or none). */
export type WithPassword = PersonRecord & { passwordHash: string; passwordLong: boolean; passwordEpoch: number };
export const hasPassword = (r: PersonRecord): r is WithPassword => r.passwordHash !== undefined;

/** What a new record starts with: a password (first-run setup), or a setup code and no password (account creation on the admin page, REQ-PRIN-029). */
export type NewRecordInit =
  | { name: string; displayName?: string; passwordHash: string; passwordLong: boolean }
  | { name: string; displayName?: string; setupCode: { hash: string; expiresAt: string } };

/** The record of a new account, at the given generation (1 at creation): no factor, and the first epoch or a pending setup code. */
export const newRecord = (init: NewRecordInit, generation = 1): PersonRecord => ({
  format: RECORD_FORMAT,
  generation,
  name: init.name,
  ...(init.displayName !== undefined ? { displayName: init.displayName } : {}),
  ...("setupCode" in init
    ? { setupCodeHash: init.setupCode.hash, setupCodeExpiry: init.setupCode.expiresAt }
    : { passwordHash: init.passwordHash, passwordLong: init.passwordLong, passwordEpoch: 1 }),
  firstBindingAt: null,
  totp: null,
  pendingTotp: null,
  passkeys: [],
  webauthnUserId: null,
  recoveryHashes: [],
  holdEventAt: null,
});

/** The record of format 1, as slice 2b sealed it: no name, no hash. Read by the one-time upgrade only, never by the serving store. */
export interface PersonRecordV1 {
  format: 1;
  generation: number;
  totp: { secret: string; ref?: string; holdEndsAt?: string } | null;
  pendingTotp: { secret: string; expiresAt: string } | null;
  passkeys: Array<Omit<PasskeyEntry, "passwordHoldEndsAt">>;
  webauthnUserId: string | null;
  recoveryHashes: string[];
  holdEventAt: string | null;
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === "string";

const PASSKEY_KEYS = ["ref", "credentialId", "publicKey", "alg", "backupEligible", "name", "addedAt", "holdEndsAt", "passwordHoldEndsAt"];
const MAX_NAME_UNITS = 4096;

/** The checks the two formats share: the factors, the codes and the hold event. `null` for any deviation. */
function parseFactors(v: Record<string, unknown>, format: 1 | 2): boolean {
  const isTime = (x: unknown): x is string => isStr(x) && !Number.isNaN(Date.parse(x));
  const totp = v["totp"];
  if (totp !== null) {
    if (!isObj(totp) || !isStr(totp["secret"]) || totp["secret"] === "") return false;
    const keys = format === 2 ? ["secret", "ref", "holdEndsAt", "passwordHoldEndsAt"] : ["secret", "ref", "holdEndsAt"];
    if (Object.keys(totp).some((k) => !keys.includes(k))) return false;
    if (totp["ref"] !== undefined && !(isStr(totp["ref"]) && /^fac_[A-Za-z0-9_-]{22}$/.test(totp["ref"]))) return false;
    if (totp["holdEndsAt"] !== undefined && !isTime(totp["holdEndsAt"])) return false;
    if (totp["passwordHoldEndsAt"] !== undefined && !isTime(totp["passwordHoldEndsAt"])) return false;
  }
  const pending = v["pendingTotp"];
  if (pending !== null && !(isObj(pending) && Object.keys(pending).length === 2 && isStr(pending["secret"]) && pending["secret"] !== "" && isStr(pending["expiresAt"]) && !Number.isNaN(Date.parse(pending["expiresAt"])))) return false;
  const passkeys = v["passkeys"];
  if (!Array.isArray(passkeys)) return false;
  for (const p of passkeys) {
    if (!isObj(p) || !isStr(p["ref"]) || !isStr(p["credentialId"]) || !isStr(p["publicKey"]) || !Number.isInteger(p["alg"]) || typeof p["backupEligible"] !== "boolean" || !isStr(p["name"]) || !isStr(p["addedAt"])) return false;
    const keys = format === 2 ? PASSKEY_KEYS : PASSKEY_KEYS.filter((k) => k !== "passwordHoldEndsAt");
    if (Object.keys(p).some((k) => !keys.includes(k))) return false;
    if (p["holdEndsAt"] !== undefined && !isTime(p["holdEndsAt"])) return false;
    if (p["passwordHoldEndsAt"] !== undefined && !isTime(p["passwordHoldEndsAt"])) return false;
  }
  const uid = v["webauthnUserId"];
  if (uid !== null && !(isStr(uid) && uid !== "")) return false;
  const hashes = v["recoveryHashes"];
  if (!Array.isArray(hashes) || !hashes.every((h) => isStr(h) && /^[0-9a-f]{64}$/.test(h))) return false;
  // A record sealed before the hold fields existed has no event.
  const event = v["holdEventAt"] ?? null;
  if (event !== null && !isTime(event)) return false;
  v["holdEventAt"] = event;
  return true;
}

function parseJson(plain: Buffer): Record<string, unknown> | null {
  let v: unknown;
  try {
    v = JSON.parse(plain.toString("utf8"));
  } catch {
    return null;
  }
  return isObj(v) ? v : null;
}

const GENERATION_OK = (g: unknown): boolean => typeof g === "number" && Number.isSafeInteger(g) && g >= 1;

/** Parses and validates a record plaintext of format 2. `null` for any deviation, unknown extra keys and format 1 included: an unreadable record fails closed. */
export function parseRecord(plain: Buffer): PersonRecord | null {
  const v = parseJson(plain);
  if (!v || v["format"] !== RECORD_FORMAT) return null;
  const allowed = new Set([
    "format", "generation", "name", "displayName", "passwordHash", "passwordLong", "passwordEpoch", "setupCodeHash", "setupCodeExpiry", "firstBindingAt", "totp", "pendingTotp",
    "passkeys", "webauthnUserId", "recoveryHashes", "holdEventAt",
  ]);
  if (Object.keys(v).some((k) => !allowed.has(k))) return null;
  if (!GENERATION_OK(v["generation"])) return null;
  const name = v["name"];
  if (!isStr(name) || name === "" || name.length > MAX_NAME_UNITS) return null;
  const display = v["displayName"];
  if (display !== undefined && !(isStr(display) && display !== "" && [...display].length <= MAX_NAME_CHARS)) return null;
  // REQ-CRYPT-111 item 1: the password fields present together or absent together; a missing optional field is absent.
  const present = ["passwordHash", "passwordLong", "passwordEpoch"].filter((k) => k in v).length;
  if (present !== 0 && present !== 3) return null;
  const hasPassword = present === 3;
  if (hasPassword) {
    const hash = v["passwordHash"];
    if (!isStr(hash) || hash === "") return null;
    if (typeof v["passwordLong"] !== "boolean") return null;
    const epoch = v["passwordEpoch"];
    if (typeof epoch !== "number" || !Number.isSafeInteger(epoch) || epoch < 1) return null;
  }
  // Item 12.2: the setup code hash and its expiry present together or absent together, and never with a password.
  const code = ["setupCodeHash", "setupCodeExpiry"].filter((k) => k in v).length;
  if (code === 1 || (code === 2 && hasPassword)) return null;
  if (code === 2 && !(isStr(v["setupCodeHash"]) && /^[0-9a-f]{64}$/.test(v["setupCodeHash"]) && isStr(v["setupCodeExpiry"]) && !Number.isNaN(Date.parse(v["setupCodeExpiry"])))) return null;
  const first = v["firstBindingAt"];
  if (first !== null && !(isStr(first) && !Number.isNaN(Date.parse(first)))) return null;
  if (!parseFactors(v, 2)) return null;
  // Item 1: a record without a password holds no factor, pending secret, user ID, recovery code hash, hold time or first binding (Cass I3).
  if (!hasPassword) {
    if (v["totp"] !== null || v["pendingTotp"] !== null || (v["passkeys"] as unknown[]).length > 0 || v["webauthnUserId"] !== null) return null;
    if ((v["recoveryHashes"] as unknown[]).length > 0 || v["holdEventAt"] !== null || first !== null) return null;
  }
  return v as unknown as PersonRecord;
}

/** Parses a record of format 1 (slice 2b), for the one-time upgrade only. `null` for any deviation. */
export function parseRecordV1(plain: Buffer): PersonRecordV1 | null {
  const v = parseJson(plain);
  if (!v || v["format"] !== RECORD_FORMAT_V1) return null;
  const allowed = new Set(["format", "generation", "totp", "pendingTotp", "passkeys", "webauthnUserId", "recoveryHashes", "holdEventAt"]);
  if (Object.keys(v).some((k) => !allowed.has(k))) return null;
  if (!GENERATION_OK(v["generation"])) return null;
  if (!parseFactors(v, 1)) return null;
  return v as unknown as PersonRecordV1;
}

/**
 * The bytes that are sealed. The store clears them after sealing. The strings of an opened `PersonRecord` (the TOTP secret, credential IDs, recovery code
 * hashes) are JavaScript strings and cannot be cleared: they stay in memory until the garbage collector reuses them, so nobody should rely on clearing.
 */
export const encodeRecord = (r: PersonRecord): Buffer => Buffer.from(JSON.stringify(r), "utf8");
