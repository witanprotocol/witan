// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The plaintext of the sealed person record (REQ-CRYPT-111 item 1) and its validation. Every secret is held as text inside the sealed value only.
// 2c adds the account name and the password hash to this shape (OI-28); the format number lets it do so.

export const RECORD_FORMAT = 1;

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
}

export interface PersonRecord {
  format: number;
  /** Compared with the row's generation on every open; `changeRecord` writes n + 1 to both. */
  generation: number;
  /** The active TOTP secret, base64url of at least 20 random bytes, with the random reference the audit log names it by (absent on a record made before Task 12). */
  totp: { secret: string; ref?: string } | null;
  pendingTotp: { secret: string; expiresAt: string } | null;
  passkeys: PasskeyEntry[];
  /** base64url of 32 random bytes, made once per account. */
  webauthnUserId: string | null;
  /** Hex of the SHA-256 form of each unused recovery code (REQ-CRYPT-111 item 8). */
  recoveryHashes: string[];
}

export const emptyRecord = (generation = 0): PersonRecord => ({ format: RECORD_FORMAT, generation, totp: null, pendingTotp: null, passkeys: [], webauthnUserId: null, recoveryHashes: [] });

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === "string";

/** Parses and validates a record plaintext. `null` for any deviation, unknown extra keys included: an unreadable record fails closed. */
export function parseRecord(plain: Buffer): PersonRecord | null {
  let v: unknown;
  try {
    v = JSON.parse(plain.toString("utf8"));
  } catch {
    return null;
  }
  if (!isObj(v) || v["format"] !== RECORD_FORMAT) return null;
  const allowed = new Set(["format", "generation", "totp", "pendingTotp", "passkeys", "webauthnUserId", "recoveryHashes"]);
  if (Object.keys(v).some((k) => !allowed.has(k))) return null;
  const generation = v["generation"];
  if (typeof generation !== "number" || !Number.isSafeInteger(generation) || generation < 1) return null;
  const totp = v["totp"];
  const totpKeys = isObj(totp) ? Object.keys(totp) : [];
  if (totp !== null && !(isObj(totp) && isStr(totp["secret"]) && totp["secret"] !== "" && (totpKeys.length === 1 || (totpKeys.length === 2 && isStr(totp["ref"]) && /^fac_[A-Za-z0-9_-]{22}$/.test(totp["ref"]))))) return null;
  const pending = v["pendingTotp"];
  if (pending !== null && !(isObj(pending) && Object.keys(pending).length === 2 && isStr(pending["secret"]) && pending["secret"] !== "" && isStr(pending["expiresAt"]) && !Number.isNaN(Date.parse(pending["expiresAt"])))) return null;
  const passkeys = v["passkeys"];
  if (!Array.isArray(passkeys)) return null;
  for (const p of passkeys) {
    if (!isObj(p) || !isStr(p["ref"]) || !isStr(p["credentialId"]) || !isStr(p["publicKey"]) || !Number.isInteger(p["alg"]) || typeof p["backupEligible"] !== "boolean" || !isStr(p["name"]) || !isStr(p["addedAt"])) return null;
    if (Object.keys(p).length !== 7) return null;
  }
  const uid = v["webauthnUserId"];
  if (uid !== null && !(isStr(uid) && uid !== "")) return null;
  const hashes = v["recoveryHashes"];
  if (!Array.isArray(hashes) || !hashes.every((h) => isStr(h) && /^[0-9a-f]{64}$/.test(h))) return null;
  return v as unknown as PersonRecord;
}

/**
 * The bytes that are sealed. The store clears them after sealing. The strings of an opened `PersonRecord` (the TOTP secret, credential IDs, recovery code
 * hashes) are JavaScript strings and cannot be cleared: they stay in memory until the garbage collector reuses them, so nobody should rely on clearing.
 */
export const encodeRecord = (r: PersonRecord): Buffer => Buffer.from(JSON.stringify(r), "utf8");
