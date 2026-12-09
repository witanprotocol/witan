// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A software WebAuthn authenticator the harness controls (spec/security/conformance-cases.md section 1, TC-AUTH-040):
// written from the W3C WebAuthn Level 3 text (registration and authentication ceremonies, authenticator data,
// attestation format `none`) and RFC 8152 (COSE, ES256), not from the server and not from the server's library. It
// produces the JSON a browser's `navigator.credentials.create()` and `.get()` would give (the `toJSON()` shapes), and
// can set or clear the user verified flag, present another origin or relying party ID, replay or alter a challenge, and
// answer with a credential the server no longer knows. The browser driver's virtual authenticator covers the happy
// paths in a real browser; this one covers the malformed ceremonies a browser would never produce.
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";

// ---- CBOR (RFC 8949), only what authenticator data and attestation objects need -------------------------------------

/** A CBOR map. The order of the entries is the order written (CTAP2 canonical order is the caller's job). */
export class CborMap {
  constructor(readonly entries: [Cbor, Cbor][]) {}
}
export type Cbor = number | string | Buffer | boolean | null | Cbor[] | CborMap;

const head = (major: number, n: number): Buffer => {
  const m = major << 5;
  if (n < 24) return Buffer.from([m | n]);
  if (n < 0x100) return Buffer.from([m | 24, n]);
  if (n < 0x10000) return Buffer.from([m | 25, n >> 8, n & 0xff]);
  const b = Buffer.alloc(5);
  b[0] = m | 26;
  b.writeUInt32BE(n, 1);
  return b;
};
export function cborEncode(v: Cbor): Buffer {
  if (v === null) return Buffer.from([0xf6]);
  if (typeof v === "boolean") return Buffer.from([v ? 0xf5 : 0xf4]);
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") {
    const b = Buffer.from(v, "utf8");
    return Buffer.concat([head(3, b.length), b]);
  }
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (v instanceof CborMap) return Buffer.concat([head(5, v.entries.length), ...v.entries.flatMap(([k, val]) => [cborEncode(k), cborEncode(val)])]);
  return Buffer.concat([head(4, v.length), ...v.map(cborEncode)]);
}

/** Decodes the subset the harness reads back (its own output, in tests): unsigned and negative ints, byte and text strings, maps (as Map) and arrays. */
export function cborDecode(buf: Buffer): unknown {
  let at = 0;
  const read = (): unknown => {
    const b = buf[at++] as number;
    const major = b >> 5;
    let n = b & 31;
    if (n === 24) n = buf[at++] as number;
    else if (n === 25) {
      n = buf.readUInt16BE(at);
      at += 2;
    } else if (n === 26) {
      n = buf.readUInt32BE(at);
      at += 4;
    } else if (n > 26 && major !== 7) throw new Error("cborDecode: unsupported length");
    switch (major) {
      case 0:
        return n;
      case 1:
        return -1 - n;
      case 2: {
        const r = Buffer.from(buf.subarray(at, at + n));
        at += n;
        return r;
      }
      case 3: {
        const r = buf.toString("utf8", at, at + n);
        at += n;
        return r;
      }
      case 4:
        return Array.from({ length: n }, read);
      case 5: {
        const m = new Map<unknown, unknown>();
        for (let i = 0; i < n; i++) {
          const k = read();
          m.set(k, read());
        }
        return m;
      }
      case 7:
        return n === 20 ? false : n === 21 ? true : null;
      default:
        throw new Error("cborDecode: unsupported type");
    }
  };
  return read();
}

// ---- Authenticator data -----------------------------------------------------------------------------------------------

export const FLAG = { UP: 0x01, UV: 0x04, BE: 0x08, BS: 0x10, AT: 0x40, ED: 0x80 } as const;
const sha256 = (b: Buffer | string): Buffer => createHash("sha256").update(b).digest();
const b64u = (b: Buffer): string => b.toString("base64url");
const fromB64u = (s: string): Buffer => Buffer.from(s, "base64url");

export interface StoredCredential {
  /** The credential ID, as base64url. */
  id: string;
  rawId: Buffer;
  privateKey: KeyObject;
  /** COSE_Key of the public key (ES256), as the attested credential data carries it. */
  cosePublicKey: Buffer;
  rpId: string;
  /** The `user.id` of the registration options: the user handle returned in assertions. */
  userId: Buffer;
  userName: string;
  signCount: number;
}

export interface CreationOptions {
  /** `PublicKeyCredentialCreationOptionsJSON` as the server sent it (challenge and user.id are base64url). */
  challenge: string;
  rp: { id?: string; name?: string };
  user: { id: string; name: string; displayName?: string };
  excludeCredentials?: { id: string }[];
}
export interface RequestOptions {
  challenge: string;
  rpId?: string;
  allowCredentials?: { id: string }[];
}
/** What a case can bend. Every field defaults to the honest value. */
export interface Bend {
  /** The origin the browser would write into client data. Default: the one the authenticator was made for. */
  origin?: string;
  /** The relying party ID the authenticator hashes. Default: the options' `rpId` (or `rp.id`, or the origin's host). */
  rpId?: string;
  /** User verified flag; default true. */
  uv?: boolean;
  /** User present flag; default true. */
  up?: boolean;
  /** Replaces the challenge in client data (a replayed or altered challenge); default: the options' challenge. */
  challenge?: string;
  /** Replaces the ceremony type in client data (`webauthn.create` at assertion and the reverse). */
  type?: "webauthn.create" | "webauthn.get";
  /** Signature counter written into authenticator data; default: the credential's own counter, incremented. */
  signCount?: number;
  /** Flips one bit of the signature. */
  corruptSignature?: boolean;
  /** Backup eligible flag. */
  backupEligible?: boolean;
  /** Answer even if `allowCredentials` does not list the credential; by default the authenticator honours the list and throws `NotAllowedError`. */
  ignoreAllowCredentials?: boolean;
  /** Which credential answers (an ID of this authenticator); default: the first one the list allows, or the newest. */
  credentialId?: string;
  /** The assertion names a credential ID this authenticator never made (TC-AUTH-040 (f), the response to an unknown credential). */
  unknownCredential?: boolean;
  /** Registration only: do not honour `excludeCredentials`. */
  ignoreExclude?: boolean;
  /**
   * The user handle of an assertion (TC-AUTH-040 (k), REQ-SEC-074 item 8): `"omit"` leaves it out of the response, a buffer sends that value instead of the credential's own.
   * The signature is unchanged, as in a browser: the handle is not signed.
   */
  userHandle?: "omit" | Buffer;
}

export class NotAllowedError extends Error {
  override name = "NotAllowedError";
}

export interface RegistrationJSON {
  id: string;
  rawId: string;
  type: "public-key";
  response: { clientDataJSON: string; attestationObject: string; transports: string[]; publicKeyAlgorithm: number; publicKey: string; authenticatorData: string };
  clientExtensionResults: Record<string, never>;
  authenticatorAttachment: string;
}
export interface AssertionJSON {
  id: string;
  rawId: string;
  type: "public-key";
  response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string };
  clientExtensionResults: Record<string, never>;
  authenticatorAttachment: string;
}

const clientData = (type: string, challenge: string, origin: string): Buffer => Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));

export class SoftwareAuthenticator {
  private readonly creds: StoredCredential[] = [];
  constructor(
    /** The origin the page was loaded from: the server's public base URL origin (REQ-SEC-074). */
    readonly origin: string,
  ) {}

  credentials(): readonly StoredCredential[] {
    return this.creds;
  }
  credential(id: string): StoredCredential {
    const c = this.creds.find((x) => x.id === id);
    if (!c) throw new Error(`no credential ${id}`);
    return c;
  }

  /** `navigator.credentials.create()` for ES256, attestation `none`. */
  register(o: CreationOptions, bend: Bend = {}): RegistrationJSON {
    const rpId = bend.rpId ?? o.rp.id ?? new URL(this.origin).hostname;
    if (!bend.ignoreExclude && (o.excludeCredentials ?? []).some((e) => this.creds.some((c) => c.id === e.id && c.rpId === rpId))) throw new NotAllowedError("a listed credential already exists");
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
    // CTAP2 canonical order: 1 (kty), 3 (alg), -1 (crv), -2 (x), -3 (y).
    const cose = cborEncode(new CborMap([[1, 2], [3, -7], [-1, 1], [-2, fromB64u(jwk.x)], [-3, fromB64u(jwk.y)]]));
    const rawId = randomBytes(32);
    const cred: StoredCredential = { id: b64u(rawId), rawId, privateKey, cosePublicKey: cose, rpId, userId: fromB64u(o.user.id), userName: o.user.name, signCount: bend.signCount ?? 0 };
    const flags = (bend.up === false ? 0 : FLAG.UP) | (bend.uv === false ? 0 : FLAG.UV) | FLAG.AT | (bend.backupEligible ? FLAG.BE : 0);
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(cred.signCount);
    const idLen = Buffer.alloc(2);
    idLen.writeUInt16BE(rawId.length);
    const authData = Buffer.concat([sha256(rpId), Buffer.from([flags]), counter, Buffer.alloc(16), idLen, rawId, cose]);
    this.creds.push(cred);
    const attestationObject = cborEncode(new CborMap([["fmt", "none"], ["attStmt", new CborMap([])], ["authData", authData]]));
    return {
      id: cred.id,
      rawId: cred.id,
      type: "public-key",
      response: {
        clientDataJSON: b64u(clientData(bend.type ?? "webauthn.create", bend.challenge ?? o.challenge, bend.origin ?? this.origin)),
        attestationObject: b64u(attestationObject),
        transports: ["internal"],
        publicKeyAlgorithm: -7,
        publicKey: b64u(createPublicKey({ key: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, format: "jwk" }).export({ type: "spki", format: "der" })),
        authenticatorData: b64u(authData),
      },
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
    };
  }

  /** `navigator.credentials.get()`. Throws `NotAllowedError` where a browser would, when no stored credential matches the list. */
  assert(o: RequestOptions, bend: Bend = {}): AssertionJSON {
    const rpId = bend.rpId ?? o.rpId ?? new URL(this.origin).hostname;
    const listed = o.allowCredentials ?? [];
    const honour = listed.length > 0 && !bend.ignoreAllowCredentials;
    let cred: StoredCredential | undefined;
    if (bend.credentialId !== undefined) cred = this.credential(bend.credentialId);
    else cred = honour ? this.creds.find((c) => listed.some((l) => l.id === c.id)) : this.creds[this.creds.length - 1];
    if (!cred) throw new NotAllowedError("no credential for this request");
    if (honour && !listed.some((l) => l.id === (cred as StoredCredential).id)) throw new NotAllowedError("the list does not name this credential");
    cred.signCount = bend.signCount ?? cred.signCount + 1;
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(cred.signCount);
    const flags = (bend.up === false ? 0 : FLAG.UP) | (bend.uv === false ? 0 : FLAG.UV) | (bend.backupEligible ? FLAG.BE : 0);
    const authData = Buffer.concat([sha256(rpId), Buffer.from([flags]), counter]);
    const cd = clientData(bend.type ?? "webauthn.get", bend.challenge ?? o.challenge, bend.origin ?? this.origin);
    const sig = sign("sha256", Buffer.concat([authData, sha256(cd)]), cred.privateKey);
    if (bend.corruptSignature) sig[sig.length - 1] = (sig[sig.length - 1] as number) ^ 1;
    const shownId = bend.unknownCredential ? b64u(randomBytes(32)) : cred.id;
    return {
      id: shownId,
      rawId: shownId,
      type: "public-key",
      response: { clientDataJSON: b64u(cd), authenticatorData: b64u(authData), signature: b64u(sig), ...(bend.userHandle === "omit" ? {} : { userHandle: b64u(bend.userHandle ?? cred.userId) }) },
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
    };
  }
}

// ---- Verification, for the harness's own checks (tests of this module and of the cases' controls) ------------------

/** Verifies an assertion the way a relying party must, so a test can show the authenticator's output is well formed. Returns the parsed parts. */
export function verifyAssertion(
  a: AssertionJSON,
  cosePublicKey: Buffer,
  expect: { origin: string; rpId: string; challenge: string; requireUv?: boolean },
): { ok: boolean; reason?: string; signCount: number; flags: number } {
  const m = cborDecode(cosePublicKey) as Map<number, unknown>;
  const key = createPublicKey({ key: { kty: "EC", crv: "P-256", x: (m.get(-2) as Buffer).toString("base64url"), y: (m.get(-3) as Buffer).toString("base64url") }, format: "jwk" });
  const authData = fromB64u(a.response.authenticatorData);
  const cdBytes = fromB64u(a.response.clientDataJSON);
  const cd = JSON.parse(cdBytes.toString()) as { type: string; challenge: string; origin: string };
  const flags = authData[32] as number;
  const signCount = authData.readUInt32BE(33);
  const bad = (reason: string): { ok: false; reason: string; signCount: number; flags: number } => ({ ok: false, reason, signCount, flags });
  if (cd.type !== "webauthn.get") return bad("type");
  if (cd.challenge !== expect.challenge) return bad("challenge");
  if (cd.origin !== expect.origin) return bad("origin");
  if (!authData.subarray(0, 32).equals(sha256(expect.rpId))) return bad("rpIdHash");
  if (!(flags & FLAG.UP)) return bad("user present");
  if (expect.requireUv && !(flags & FLAG.UV)) return bad("user verified");
  const good = verify256(key, Buffer.concat([authData, sha256(cdBytes)]), fromB64u(a.response.signature));
  return good ? { ok: true, signCount, flags } : bad("signature");
}
import { verify } from "node:crypto";
const verify256 = (key: KeyObject, data: Buffer, sig: Buffer): boolean => verify("sha256", data, key, sig);
