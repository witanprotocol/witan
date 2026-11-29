// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { SignJWT, compactVerify, decodeJwt, decodeProtectedHeader, importJWK, type JWK } from "jose";
import { fullFlow, setupOAuth, type OAuthEnv } from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

// REQ-SEC-007 (jwks_uri, public parameters only) and REQ-SEC-001 (no key taken from the token header).
describe("JWK Set and token header parameters", () => {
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

  it("metadata names a jwks_uri that serves public keys only, and a token verifies against it", async () => {
    const meta = (await env.app.inject({ method: "GET", url: "/.well-known/oauth-authorization-server" })).json<
      Record<string, string>
    >();
    expect(meta["jwks_uri"]).toBe("http://localhost:3000/.well-known/jwks.json");
    const tok = await fullFlow(env);
    const res = await env.app.inject({ method: "GET", url: new URL(meta["jwks_uri"] as string).pathname });
    expect(res.statusCode).toBe(200);
    const set = res.json<{ keys: (JWK & { kid: string })[] }>();
    expect(set.keys.length).toBeGreaterThan(0);
    for (const k of set.keys) {
      for (const priv of ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]) expect(k).not.toHaveProperty(priv);
      expect(k.kty).toBe("EC");
    }
    const kid = decodeProtectedHeader(tok.access_token).kid;
    const key = set.keys.find((k) => k.kid === kid);
    expect(key).toBeDefined();
    await expect(compactVerify(tok.access_token, await importJWK({ ...key, alg: "ES256" }, "ES256"))).resolves.toBeDefined();
  });

  // A token signed by the real key with every claim valid, plus one forbidden header parameter.
  async function withHeader(real: string, extra: Record<string, unknown>): Promise<string> {
    const claims = decodeJwt(real);
    const { kid } = decodeProtectedHeader(real);
    const { rows } = await db.pool.query<{ private_jwk: JWK; public_jwk: JWK }>(
      "select private_jwk, public_jwk from oauth_signing_keys where kid = $1",
      [kid],
    );
    const key = await importJWK({ ...rows[0]?.private_jwk, alg: "ES256" }, "ES256");
    const fill = extra["jwk"] === "own" ? { jwk: rows[0]?.public_jwk } : extra;
    return new SignJWT({ client_id: claims["client_id"], org: claims["org"], sid: claims["sid"], scope: claims["scope"] })
      .setProtectedHeader({ alg: "ES256", kid: kid ?? "", typ: "at+jwt", ...fill })
      .setIssuer(claims.iss as string)
      .setAudience(claims.aud as string)
      .setSubject(claims.sub as string)
      .setJti(claims.jti as string)
      .setIssuedAt(claims.iat as number)
      .setExpirationTime(claims.exp as number)
      .sign(key);
  }

  it("control: the same recipe with no extra header parameter is accepted", async () => {
    const tok = await fullFlow(env);
    expect((await call(await withHeader(tok.access_token, {}))).statusCode).toBe(200);
  });

  it.each([
    ["jwk", { jwk: "own" }],
    ["jku", { jku: "http://127.0.0.1:1/jwks.json" }],
    ["x5u", { x5u: "http://127.0.0.1:1/cert.pem" }],
    ["x5c", { x5c: ["MIIB"] }],
  ])("refuses a brain-signed token whose header carries %s", async (_name, extra) => {
    const tok = await fullFlow(env);
    expect((await call(await withHeader(tok.access_token, extra))).statusCode).toBe(401);
  });
});
