// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { CompactSign, exportJWK, generateKeyPair, type CryptoKey, type JWK } from "jose";
import type { Signer } from "../../src/oauth/signer.js";

/** An in-memory ES256 signer for the tests of slice 1 routes that need a token service but not the key hierarchy. */
export async function memorySigner(): Promise<Signer> {
  const { publicKey, privateKey } = await generateKeyPair("ES256");
  const kid = randomUUID();
  const pub = await exportJWK(publicKey);
  const jwk: JWK = { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y, kid, alg: "ES256", use: "sig" };
  return {
    currentKid: () => kid,
    publicJwks: () => [jwk],
    verificationKey: (k: string): CryptoKey | undefined => (k === kid ? (publicKey as CryptoKey) : undefined),
    async sign(header, claims) {
      return new CompactSign(new TextEncoder().encode(JSON.stringify(claims)))
        .setProtectedHeader({ alg: "ES256", kid, typ: "at+jwt", ...header } as { alg: string })
        .sign(privateKey);
    },
  };
}
