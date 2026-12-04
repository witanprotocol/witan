// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The brain token signing key (REQ-CRYPT-031, 123). The private part is sealed in the keyring under the signing-key wrapping key; this
// module is the only code that opens it. The opened key is imported non-extractable, so it can sign and nothing can read it back.
import { createPrivateKey, createPublicKey, randomUUID } from "node:crypto";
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
  const refuse = async (kid: string, reason: string): Promise<void> => {
    // Content-free: the key ID and a fixed reason, never a key or any part of one.
    await ring.log({ event: "unwrap_failed", at: clock.now(), keyId: kid, reason, trigger: "startup" }).catch(() => undefined);
    d.log(`signing key ${kid} refused: ${reason}`);
  };

  // REQ-CRYPT-123 item 5: a public key is trusted, published and used to verify a token only if it is derived from a private part that opens under
  // the AAD (org, kid, algorithm, org key version) and equals the stored public part. Anyone who can write the keyring can add a row, but cannot
  // make a private part that opens. In slice 2a a row with no private part that opens is ignored: the tag for a retired key comes with rotation.
  const trusted = new Map<string, JWK>();
  let signKey: CryptoKey | undefined;
  for (const r of live) {
    if (!r.sealedPrivate) {
      await refuse(r.kid, "signing_key_untrusted");
      continue;
    }
    let plain: Buffer;
    try {
      plain = open(keys.signingKeyWrappingKey(r.orgKeyVersion), r.sealedPrivate, aadFor(orgId, r.kid, r.orgKeyVersion), sealedKeyIdOf(r.orgKeyVersion));
    } catch (e) {
      if (r === current) throw e;
      await refuse(r.kid, "signing_key_untrusted");
      continue;
    }
    try {
      const pem = plain.toString("utf8");
      const derived = createPublicKey(createPrivateKey(pem)).export({ format: "jwk" });
      const stored = r.publicJwk as JWK;
      if (derived.crv !== stored.crv || derived.x !== stored.x || derived.y !== stored.y) {
        await refuse(r.kid, "signing_public_mismatch");
        if (r === current) throw new Error("the signing key's public part does not match its sealed private part");
        continue;
      }
      trusted.set(r.kid, { kty: derived.kty, crv: derived.crv, x: derived.x, y: derived.y, kid: r.kid, alg: ALG, use: "sig" });
      if (r === current) signKey = (await importPKCS8(pem, ALG, { extractable: false })) as CryptoKey;
    } finally {
      plain.fill(0);
    }
  }
  if (!signKey) throw new Error("no current signing key");

  const verify = new Map<string, CryptoKey>();
  const published: JWK[] = [];
  for (const [kid, j] of trusted) {
    verify.set(kid, (await importJWK(j, ALG)) as CryptoKey);
    published.push({ kty: j.kty, crv: j.crv, x: j.x, y: j.y, kid, alg: ALG, use: "sig" });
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
