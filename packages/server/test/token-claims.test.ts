// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { SignJWT, decodeJwt, decodeProtectedHeader, importJWK, type JWK } from "jose";
import { fullFlow, setupOAuth, type OAuthEnv } from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

/**
 * Fix round 1, item 15: the issuer and audience checks, each tested alone.
 * The tokens here are signed by the REAL signing key with every other claim valid,
 * so only the claim under test can cause the refusal.
 */
describe("access token issuer and audience checks", () => {
  let db: TestDb;
  let env: OAuthEnv;

  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await env?.app.close();
    await db.stop();
  });
  beforeEach(async () => {
    await env?.app.close();
    env = await setupOAuth(db);
  });

  async function resign(real: string, over: { iss?: string; aud?: string }): Promise<string> {
    const claims = decodeJwt(real);
    const { kid } = decodeProtectedHeader(real);
    const { rows } = await db.pool.query<{ private_jwk: JWK }>("select private_jwk from oauth_signing_keys where kid = $1", [kid]);
    const key = await importJWK({ ...rows[0]?.private_jwk, alg: "ES256" }, "ES256");
    return new SignJWT({ client_id: claims["client_id"], org: claims["org"], sid: claims["sid"], scope: claims["scope"] })
      .setProtectedHeader({ alg: "ES256", kid: kid ?? "", typ: "at+jwt" })
      .setIssuer(over.iss ?? (claims.iss as string))
      .setAudience(over.aud ?? (claims.aud as string))
      .setSubject(claims.sub as string)
      .setJti(claims.jti as string)
      .setIssuedAt(claims.iat as number)
      .setExpirationTime(claims.exp as number)
      .sign(key);
  }

  const call = (token: string) =>
    env.app.inject({
      method: "POST",
      url: "/mcp",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `Bearer ${token}`,
      },
      payload: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });

  it("control: the same recipe with correct claims is accepted", async () => {
    const tok = await fullFlow(env);
    expect((await call(await resign(tok.access_token, {}))).statusCode).toBe(200);
  });

  it("a token with the wrong issuer alone is refused", async () => {
    const tok = await fullFlow(env);
    const res = await call(await resign(tok.access_token, { iss: "https://other.example" }));
    expect(res.statusCode).toBe(401);
  });

  it("a token with the wrong audience alone is refused", async () => {
    const tok = await fullFlow(env);
    const res = await call(await resign(tok.access_token, { aud: "http://localhost:3000/other" }));
    expect(res.statusCode).toBe(401);
  });
});
