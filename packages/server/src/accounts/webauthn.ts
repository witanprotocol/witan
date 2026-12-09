// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Passkeys as a second factor (BP-26 Task 7; REQ-SEC-074, REQ-CRYPT-111 item 7). The library is trusted for CBOR, COSE and signature checks; every policy
// check around it is ours: the origin is compared exactly, the relying party ID is the host of the public base URL, user verification is required,
// attestation is "none", only ES256, RS256 and EdDSA are accepted, the signature counter rule is applied here, and a failure of any kind is one answer.
import type { PersonHandle } from "../directory/types.js";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { Ajv2020 } from "ajv/dist/2020.js";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { decodeCredentialPublicKey } from "@simplewebauthn/server/helpers";
import type { Pool, PoolClient } from "pg";
import type { Clock } from "../clock.js";
import { CHALLENGE_SECONDS } from "./lifetimes.js";
import type { PasskeyEntry } from "./record.js";
import type { AccountRecordStore } from "./store.js";

/** ES256, RS256, EdDSA (COSE algorithm numbers). */
export const ALGORITHMS = [-7, -257, -8] as const;
export const CHALLENGE_LIFETIME_MS = CHALLENGE_SECONDS * 1000;
export const CEREMONY_TIMEOUT_MS = 60_000;

export interface RelyingParty {
  /** The host of the public base URL, without a port. */
  rpId: string;
  /** The exact origin the browser reports, port included. */
  origin: string;
}

export const relyingParty = (publicBaseUrl: URL): RelyingParty => ({ rpId: publicBaseUrl.hostname, origin: publicBaseUrl.origin });

const sha256hex = (s: string): string => createHash("sha256").update(s).digest("hex");

/** What is stored of a challenge: its SHA-256 (Cass PI9). The verifier finds the row by the hash of the challenge in the signed client data. */
export const challengeHash = (challenge: string): string => sha256hex(challenge);

type Bytes = Uint8Array<ArrayBuffer>;
export type ChallengeOwner = { kind: "attempt" | "session" | "passkey"; id: string };

/** The owner column of a challenge: a page session, a password sign-in attempt, or a passkey sign-in (slice 2d; exactly one is set). */
export const OWNER_COLUMN = { session: "session_id", attempt: "attempt_id", passkey: "passkey_signin_id" } as const;
export type ChallengePurpose = "signin" | "stepup" | "register";

/** Makes a challenge of 256 random bits, bound to one purpose and one owner (a sign-in attempt, a passkey sign-in or a page session), valid for five minutes, usable once. */
export async function issueChallenge(db: Pick<Pool | PoolClient, "query">, clock: Clock, purpose: ChallengePurpose, owner: ChallengeOwner): Promise<{ bytes: Bytes; challenge: string }> {
  const bytes = new Uint8Array(randomBytes(32));
  const challenge = Buffer.from(bytes).toString("base64url");
  const now = clock.now();
  // One live challenge per owner: asking again replaces the one before (so options requests cannot pile up rows). The rows of everyone else are not
  // touched here; `sweepChallenges` removes what has expired.
  // The column names are the constants above, never input.
  await db.query(`delete from webauthn_challenges where ${OWNER_COLUMN[owner.kind]} = $1 and used_at is null`, [owner.id]);
  await db.query(
    `insert into webauthn_challenges (challenge_hash, purpose, session_id, attempt_id, passkey_signin_id, created_at, expires_at)
     values ($1, $2, $3, $4, $5, $6, $7)`,
    [
      challengeHash(challenge),
      purpose,
      owner.kind === "session" ? owner.id : null,
      owner.kind === "attempt" ? owner.id : null,
      owner.kind === "passkey" ? owner.id : null,
      now,
      new Date(now.getTime() + CHALLENGE_LIFETIME_MS),
    ],
  );
  return { bytes, challenge };
}

/**
 * Uses up one challenge of this owner and purpose, once: true only for a challenge that exists, was issued for this owner and this purpose, is not used
 * and has not expired (REQ-SEC-074 item 2). The registration route calls it before it verifies the response, whatever the response turns out to be.
 */
export async function claimChallenge(db: Pick<Pool | PoolClient, "query">, clock: Clock, purpose: ChallengePurpose, owner: ChallengeOwner, challenge: string): Promise<boolean> {
  const r = await db.query(
    `update webauthn_challenges set used_at = $2
      where challenge_hash = $1 and purpose = $3 and used_at is null and expires_at > $2 and ${OWNER_COLUMN[owner.kind]} = $4`,
    [challengeHash(challenge), clock.now(), purpose, owner.id],
  );
  return (r.rowCount ?? 0) === 1;
}

/** Removes the challenges that have expired, for every owner. Run by the timer; returns how many went. */
export async function sweepChallenges(db: Pick<Pool | PoolClient, "query">, clock: Clock): Promise<number> {
  const r = await db.query("delete from webauthn_challenges where expires_at <= $1", [clock.now()]);
  return r.rowCount ?? 0;
}

/** Options for a sign-in or step-up assertion. `allowCredentials` lists only the credentials of the account's record; the server does not rely on it. */
export async function authenticationOptions(rp: RelyingParty, creds: readonly PasskeyEntry[], challenge: Bytes): Promise<PublicKeyCredentialRequestOptionsJSON> {
  const options = await generateAuthenticationOptions({
    rpID: rp.rpId,
    allowCredentials: creds.map((c) => ({ id: c.credentialId })),
    challenge,
    timeout: CEREMONY_TIMEOUT_MS,
    userVerification: "required",
  });
  // With no credential to name (a passkey sign-in, slice 2d), no `allowCredentials` key at all: the browser offers the passkeys it holds for this site.
  if (creds.length === 0) delete options.allowCredentials;
  return options;
}

export type Verdict = { kind: "ok"; counter: number; flags: number } | { kind: "regression" } | { kind: "failed" };

/** The counter rule (REQ-SEC-074 item 7): a counter that does not exceed the stored one, when either is non-zero, is a regression. */
export function counterRegressed(counter: number, stored: number): boolean {
  return (counter > 0 || stored > 0) && counter <= stored;
}

/** The flag bits kept per credential: backup eligible and backed up. */
const flagBits = (eligible: boolean, backedUp: boolean): number => (eligible ? 1 : 0) | (backedUp ? 2 : 0);

/**
 * Verifies one assertion against one credential of the account's record (REQ-SEC-074 items 1 to 3, 7). The library's own counter rule is switched off
 * (its stored counter is 0) because it throws an error whose type cannot be told from a bad signature; the rule is applied here, after the signature
 * verified: a counter that does not exceed the stored one (when either is non-zero) is a `regression`, never an accepted sign-in.
 */
export async function verifyAssertion(rp: RelyingParty, response: AuthenticationResponseJSON, challenge: string, entry: PasskeyEntry, storedCounter: number): Promise<Verdict> {
  try {
    const out = await verifyAuthenticationResponse({
      response,
      expectedChallenge: challenge,
      expectedOrigin: rp.origin,
      expectedRPID: rp.rpId,
      credential: { id: entry.credentialId, publicKey: new Uint8Array(Buffer.from(entry.publicKey, "base64url")), counter: 0 },
      requireUserVerification: true,
    });
    const info = out.authenticationInfo;
    if (!out.verified || !info.userVerified || info.credentialID !== entry.credentialId) return { kind: "failed" };
    if (counterRegressed(info.newCounter, storedCounter)) return { kind: "regression" };
    return { kind: "ok", counter: info.newCounter, flags: flagBits(info.credentialDeviceType === "multiDevice", info.credentialBackedUp) };
  } catch {
    return { kind: "failed" };
  }
}

/**
 * The public key a passkey sign-in verifies against when no record holds the credential (slice 2d; REQ-SEC-062 item 5, TC-AUTH-040 j): one ES256 key made
 * in memory at start and never stored, encoded as a COSE EC2 key the way a record holds one, so the unknown credential costs the one signature check a
 * known one costs. Its private half is discarded: nothing can sign for it.
 */
const DUMMY_COSE_KEY = ((): string => {
  const jwk = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" });
  const x = Buffer.from(jwk.x as string, "base64url");
  const y = Buffer.from(jwk.y as string, "base64url");
  // {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
  return Buffer.concat([Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]), x, Buffer.from([0x22, 0x58, 0x20]), y]).toString("base64url");
})();

/** The entry the verification of an unknown credential runs against: the dummy key under the credential ID the client named. */
export function dummyPasskeyEntry(credentialId: string): PasskeyEntry {
  return { ref: "", credentialId, publicKey: DUMMY_COSE_KEY, alg: -7, backupEligible: false, name: "", addedAt: "1970-01-01T00:00:00.000Z" };
}

/** The WebAuthn user ID: 32 random bytes made once per account and held only in its record (REQ-SEC-074 item 6). Never the handle, name or a directory ID. */
export async function ensureUserId(store: AccountRecordStore, handle: PersonHandle): Promise<string | null> {
  const r = await store.changeRecord(handle, (rec) => {
    rec.webauthnUserId ??= randomBytes(32).toString("base64url");
    return rec.webauthnUserId;
  });
  return r.kind === "ok" ? r.value : null;
}

/** Options for registering a passkey: attestation none, user verification required, the record's user ID passed explicitly. */
export function registrationOptions(
  rp: RelyingParty,
  who: { userId: string; accountName: string },
  existing: readonly PasskeyEntry[],
  challenge: Bytes,
): Promise<PublicKeyCredentialCreationOptionsJSON> {
  return generateRegistrationOptions({
    rpName: "Witan",
    rpID: rp.rpId,
    userName: who.accountName,
    userDisplayName: who.accountName,
    userID: new Uint8Array(Buffer.from(who.userId, "base64url")),
    challenge,
    timeout: CEREMONY_TIMEOUT_MS,
    attestationType: "none",
    excludeCredentials: existing.map((c) => ({ id: c.credentialId })),
    authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
    supportedAlgorithmIDs: [...ALGORITHMS],
  });
}

export type Registered = { ok: true; credentialId: string; publicKey: string; alg: number; backupEligible: boolean; counter: number } | { ok: false };

/** Verifies a registration response (called by the registration route of Task 12 and by tests): UV, origin, RP ID, challenge, "none" attestation, an allowed algorithm. */
export async function verifyRegistration(rp: RelyingParty, response: RegistrationResponseJSON, challenge: string): Promise<Registered> {
  try {
    const out = await verifyRegistrationResponse({
      response,
      expectedChallenge: challenge,
      expectedOrigin: rp.origin,
      expectedRPID: rp.rpId,
      requireUserPresence: true,
      requireUserVerification: true,
      supportedAlgorithmIDs: [...ALGORITHMS],
    });
    if (!out.verified) return { ok: false };
    const info = out.registrationInfo;
    if (info.fmt !== "none" || !info.userVerified) return { ok: false };
    const alg = decodeCredentialPublicKey(info.credential.publicKey).get(3);
    if (typeof alg !== "number" || !(ALGORITHMS as readonly number[]).includes(alg)) return { ok: false };
    return {
      ok: true,
      credentialId: info.credential.id,
      publicKey: Buffer.from(info.credential.publicKey).toString("base64url"),
      alg,
      backupEligible: info.credentialDeviceType === "multiDevice",
      counter: info.credential.counter,
    };
  } catch {
    return { ok: false };
  }
}

/**
 * The shape of the assertion the browser posts (`AuthenticationResponseJSON`), with a length on every string: a body that does not fit it never reaches the
 * guard's transaction, so it takes no lock and counts no failure (fix round 1, item 13, Rex I7). The signature itself is checked later, by the library.
 */
const b64 = (max: number) => ({ type: "string", maxLength: max, pattern: "^[A-Za-z0-9_-]*$" });
const assertionSchema = {
  type: "object",
  required: ["id", "rawId", "type", "response", "clientExtensionResults"],
  additionalProperties: true,
  properties: {
    id: b64(1400),
    rawId: b64(1400),
    type: { const: "public-key" },
    authenticatorAttachment: { type: "string", maxLength: 32 },
    clientExtensionResults: { type: "object" },
    response: {
      type: "object",
      required: ["clientDataJSON", "authenticatorData", "signature"],
      additionalProperties: true,
      properties: {
        clientDataJSON: b64(8192),
        authenticatorData: b64(8192),
        signature: b64(4096),
        userHandle: b64(256),
      },
    },
  },
} as const;
const ajv = new Ajv2020({ strict: true, allErrors: false });
const assertionValid = ajv.compile<AuthenticationResponseJSON>(assertionSchema);

/** True when `value` has the shape of an assertion response, so the library and the guard may be given it. */
export function assertionShapeOk(value: unknown): value is AuthenticationResponseJSON {
  return assertionValid(value);
}

/** The challenge string inside a response's signed client data, or "" when the client data cannot be read. Only used to find the stored hash. */
export function challengeOf(response: { response?: { clientDataJSON?: unknown } }): string {
  try {
    const raw = response.response?.clientDataJSON;
    if (typeof raw !== "string") return "";
    const cd = JSON.parse(Buffer.from(raw, "base64url").toString("utf8")) as { challenge?: unknown };
    return typeof cd.challenge === "string" ? cd.challenge : "";
  } catch {
    return "";
  }
}
