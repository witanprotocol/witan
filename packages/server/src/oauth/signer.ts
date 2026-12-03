// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The brain token signing key (REQ-CRYPT-031, 123). The private part is sealed in the keyring under the signing-key wrapping key; this
// module is the only code that opens it. The opened key is imported non-extractable, so it can sign and nothing can read it back.
import { randomUUID } from "node:crypto";
import { CompactSign, exportJWK, exportPKCS8, generateKeyPair, importJWK, importPKCS8, type CryptoKey, type JWK } from "jose";
import type { Clock } from "../clock.js";
import { aad } from "../crypto/encoding.js";
import { open, seal } from "../crypto/aead.js";
import { KeyServiceUnavailable, type KeyService } from "../crypto/key-service.js";
import type { KeyringStore, SigningKeyRecord } from "../keyring/store.js";

export interface Signer {
  currentKid(): string;
  /** Public EC parameters of every key a live token may still verify against, never anything private (REQ-SEC-007). */
  publicJwks(): JWK[];
  verificationKey(kid: string): CryptoKey | undefined;
  /** Signs `claims` as a compact JWS. `header` members are added to the default `alg`, `kid` and `typ` (the test hook may override them). */
  sign(header: Record<string, unknown>, claims: Record<string, unknown>): Promise<string>;
}

const ALG = "ES256";
const sealedKeyIdOf = (orgKeyVersion: number): string => `signing-kw_${orgKeyVersion}`;
const aadFor = (orgId: string, kid: string, orgKeyVersion: number): Buffer =>
  aad("signing_key", { org_id: orgId, kid, alg: ALG, org_key_version: orgKeyVersion });

export interface SignerDeps {
  keys: KeyService;
  ring: KeyringStore;
  clock: Clock;
  log: (line: string) => void;
  /** How many slice 1 plain signing keys migration 0008 destroyed; logged once, when the first sealed key is created. */
  legacyDestroyedCount?: () => Promise<number>;
}

/** Loads the sealed signing key, creating one when the keyring holds none. Throws when a stored key does not open. */
export async function createSigner(d: SignerDeps): Promise<Signer> {
  const { keys, ring, clock } = d;
  let rows = await ring.signingKeyRows();
  if (!rows.some((r) => r.state === "current")) {
    const orgId = keys.currentOrgId;
    const orgKeyVersion = keys.orgKeyVersion;
    const { publicKey, privateKey } = await generateKeyPair(ALG, { extractable: true });
    const kid = randomUUID();
    const pub = await exportJWK(publicKey);
    const publicJwk = { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y, kid, alg: ALG, use: "sig" };
    const sealed = seal(
      keys.signingKeyWrappingKey(orgKeyVersion),
      sealedKeyIdOf(orgKeyVersion),
      Buffer.from(await exportPKCS8(privateKey), "utf8"),
      aadFor(orgId, kid, orgKeyVersion),
    );
    const at = clock.now();
    const legacy = (await d.legacyDestroyedCount?.()) ?? 0;
    const entries = [
      { event: "signing_key_created" as const, at, keyId: kid, orgId, trigger: "startup" },
      ...(legacy > 0
        ? [{ event: "signing_key_destroyed" as const, at, orgId, reason: "pre_2a_unsealed_migration_0008", count: legacy }]
        : []),
    ];
    const made = await ring.createSigningKeyIfNone({ kid, alg: ALG, publicJwk, sealedPrivate: sealed, orgKeyVersion }, entries);
    if (made) d.log(`signing key ${kid} created`);
    rows = await ring.signingKeyRows();
  }

  const live = rows.filter((r): r is SigningKeyRecord & { state: "current" | "retired" } => r.state !== "destroyed");
  const current = live.filter((r) => r.state === "current").at(-1);
  if (!current?.sealedPrivate) throw new Error("no current signing key");
  const orgId = keys.currentOrgId;
  const plain = open(
    keys.signingKeyWrappingKey(current.orgKeyVersion),
    current.sealedPrivate,
    aadFor(orgId, current.kid, current.orgKeyVersion),
    sealedKeyIdOf(current.orgKeyVersion),
  );
  const signKey = (await importPKCS8(plain.toString("utf8"), ALG, { extractable: false })) as CryptoKey;
  plain.fill(0);

  const verify = new Map<string, CryptoKey>();
  const published: JWK[] = [];
  for (const r of live) {
    verify.set(r.kid, (await importJWK({ ...r.publicJwk, alg: ALG } as JWK, ALG)) as CryptoKey);
    const j = r.publicJwk as JWK;
    published.push({ kty: j.kty, crv: j.crv, x: j.x, y: j.y, kid: r.kid, alg: ALG, use: "sig" });
  }

  return {
    currentKid: () => current.kid,
    publicJwks: () => published,
    verificationKey: (kid) => verify.get(kid),
    async sign(header, claims) {
      return new CompactSign(new TextEncoder().encode(JSON.stringify(claims)))
        .setProtectedHeader({ alg: ALG, kid: current.kid, typ: "at+jwt", ...header } as { alg: string })
        .sign(signKey);
    },
  };
}

/**
 * A signer the server hands to the token service before the keys are unlocked (setup pending, or the key file not yet in place). Every
 * call throws `KeyServiceUnavailable` until `set` runs, so a token is never issued or checked without the sealed key.
 */
export function lazySigner(): { signer: Signer; set(s: Signer): void } {
  let inner: Signer | undefined;
  const get = (): Signer => {
    if (!inner) throw new KeyServiceUnavailable();
    return inner;
  };
  return {
    set: (s) => {
      inner = s;
    },
    signer: {
      currentKid: () => get().currentKid(),
      publicJwks: () => get().publicJwks(),
      verificationKey: (kid) => get().verificationKey(kid),
      sign: (h, c) => get().sign(h, c),
    },
  };
}
