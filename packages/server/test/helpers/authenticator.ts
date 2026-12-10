// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A software WebAuthn authenticator for the server tests (BP-26 Task 7): ES256 credentials, attestation "none", and every flag the policy checks under the
// caller's control. It is not shared with the conformance package, which writes its own.
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";

const b64 = (b: Buffer | Uint8Array): string => Buffer.from(b).toString("base64url");
const sha256 = (b: Buffer | string): Buffer => createHash("sha256").update(b).digest();

// A minimal CBOR encoder: unsigned and negative integers, byte strings, text strings and maps.
function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  return Buffer.from([(major << 5) | 25, n >> 8, n & 255]);
}
type Cbor = number | Buffer | string | Map<number | string, Cbor>;
function cbor(v: Cbor): Buffer {
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (typeof v === "string") return Buffer.concat([head(3, Buffer.byteLength(v)), Buffer.from(v)]);
  return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
}

export interface Flags {
  up?: boolean;
  uv?: boolean;
  be?: boolean;
  bs?: boolean;
}

export class SoftAuthenticator {
  readonly credentialId = randomBytes(32);
  private readonly privateKey: KeyObject;
  private readonly x: Buffer;
  private readonly y: Buffer;
  counter = 0;
  constructor(readonly opts: { origin: string; rpId: string } = { origin: "http://localhost:3000", rpId: "localhost" }) {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.privateKey = privateKey;
    const jwk = publicKey.export({ format: "jwk" });
    this.x = Buffer.from(jwk.x as string, "base64url");
    this.y = Buffer.from(jwk.y as string, "base64url");
  }
  get id(): string {
    return b64(this.credentialId);
  }
  /** The credential's COSE public key, as a record stores it (base64url): for a record sealed by hand rather than through a registration. */
  get publicKey(): string {
    return b64(this.cose());
  }
  private cose(): Buffer {
    return cbor(new Map<number, Cbor>([[1, 2], [3, -7], [-1, 1], [-2, this.x], [-3, this.y]]));
  }
  private flagByte(f: Flags, attested: boolean): number {
    return (f.up === false ? 0 : 1) | (f.uv === false ? 0 : 4) | (f.be ? 8 : 0) | (f.bs ? 16 : 0) | (attested ? 64 : 0);
  }
  private authData(rpId: string, f: Flags, counter: number, attested: boolean): Buffer {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(counter);
    const base = Buffer.concat([sha256(rpId), Buffer.from([this.flagByte(f, attested)]), c]);
    if (!attested) return base;
    const len = Buffer.alloc(2);
    len.writeUInt16BE(this.credentialId.length);
    return Buffer.concat([base, Buffer.alloc(16), len, this.credentialId, this.cose()]);
  }
  private clientData(type: string, challenge: string, origin: string): Buffer {
    return Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  }

  /** The JSON a browser's `navigator.credentials.create` would hand back. */
  register(challenge: string, over: { origin?: string; rpId?: string; flags?: Flags; type?: string } = {}) {
    const authData = this.authData(over.rpId ?? this.opts.rpId, over.flags ?? {}, this.counter, true);
    const attestation = cbor(new Map<string, Cbor>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]));
    return {
      id: this.id,
      rawId: this.id,
      type: "public-key" as const,
      response: { clientDataJSON: b64(this.clientData(over.type ?? "webauthn.create", challenge, over.origin ?? this.opts.origin)), attestationObject: b64(attestation), transports: ["internal"] },
      clientExtensionResults: {},
    };
  }

  /** The JSON of `navigator.credentials.get`. `counter` defaults to one more than the last value this authenticator sent. */
  assert(challenge: string, over: { origin?: string; rpId?: string; flags?: Flags; type?: string; counter?: number; userHandle?: string; badSignature?: boolean } = {}) {
    this.counter = over.counter ?? this.counter + 1;
    const authData = this.authData(over.rpId ?? this.opts.rpId, over.flags ?? {}, this.counter, false);
    const cd = this.clientData(over.type ?? "webauthn.get", challenge, over.origin ?? this.opts.origin);
    const sig = sign("sha256", Buffer.concat([authData, sha256(cd)]), this.privateKey);
    if (over.badSignature) sig[sig.length - 1] = (sig[sig.length - 1] as number) ^ 0xff;
    return {
      id: this.id,
      rawId: this.id,
      type: "public-key" as const,
      response: { clientDataJSON: b64(cd), authenticatorData: b64(authData), signature: b64(sig), ...(over.userHandle ? { userHandle: over.userHandle } : {}) },
      clientExtensionResults: {},
    };
  }
}
