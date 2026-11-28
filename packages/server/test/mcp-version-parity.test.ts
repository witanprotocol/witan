// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { SignJWT, decodeJwt, decodeProtectedHeader, importJWK, type JWK } from "jose";
import { fullFlow, setupOAuth, type OAuthEnv } from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

/**
 * Fix round 1, item 29: the legacy 2025 fallback is kept, and choosing it skips no check. The token guard
 * runs in `onRequest`, before the SDK splits on protocol version, so each token case must give the same
 * refusal on 2026-07-28 and on the legacy version.
 */
const MODERN = "2026-07-28";
const META = {
  "io.modelcontextprotocol/protocolVersion": MODERN,
  "io.modelcontextprotocol/clientInfo": { name: "t", version: "0" },
  "io.modelcontextprotocol/clientCapabilities": {},
};
const CHALLENGE =
  'Bearer resource_metadata="http://localhost:3000/.well-known/oauth-protected-resource", scope="witan"';

type Variant = "modern" | "legacy";
const VARIANTS: Variant[] = ["modern", "legacy"];

describe("token checks are identical on 2026-07-28 and the legacy protocol", () => {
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

  function call(v: Variant, token: string | null) {
    const auth = token ? { authorization: `Bearer ${token}` } : {};
    if (v === "modern") {
      return env.app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          "mcp-protocol-version": MODERN,
          "mcp-method": "tools/list",
          ...auth,
        },
        payload: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: META } }),
      });
    }
    return env.app.inject({
      method: "POST",
      url: "/mcp",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...auth },
      payload: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } },
      }),
    });
  }

  async function resign(real: string, over: { iss?: string; aud?: string; org?: string; lifetime?: number; noIat?: boolean }): Promise<string> {
    const claims = decodeJwt(real);
    const { kid } = decodeProtectedHeader(real);
    const { rows } = await db.pool.query<{ private_jwk: JWK }>("select private_jwk from oauth_signing_keys where kid = $1", [kid]);
    const key = await importJWK({ ...rows[0]?.private_jwk, alg: "ES256" }, "ES256");
    const iat = claims.iat as number;
    const jwt = new SignJWT({ client_id: claims["client_id"], org: over.org ?? claims["org"], sid: claims["sid"], scope: claims["scope"] })
      .setProtectedHeader({ alg: "ES256", kid: kid ?? "", typ: "at+jwt" })
      .setIssuer(over.iss ?? (claims.iss as string))
      .setAudience(over.aud ?? (claims.aud as string))
      .setSubject(claims.sub as string)
      .setJti(claims.jti as string)
      .setExpirationTime(over.lifetime !== undefined ? iat + over.lifetime : (claims.exp as number));
    if (!over.noIat) jwt.setIssuedAt(iat);
    return jwt.sign(key);
  }

  const refused = (res: { statusCode: number; headers: Record<string, unknown> }) => {
    expect(res.statusCode).toBe(401);
    expect(res.headers["www-authenticate"]).toBe(CHALLENGE);
  };

  const cases: { name: string; token: (real: string) => Promise<string | null> | string | null; before?: () => Promise<void> }[] = [
    { name: "no token", token: () => null },
    { name: "wrong issuer", token: (r) => resign(r, { iss: "https://other.example" }) },
    { name: "wrong audience", token: (r) => resign(r, { aud: "http://localhost:3000/other" }) },
    { name: "org claim of a different organisation", token: (r) => resign(r, { org: "aaaaaaaaaaaaaaaaaaaaaaaaaa" }) },
    // REQ-SEC-008: the signed lifetime is capped at 900 s, whatever the server is configured to issue.
    { name: "signed lifetime of 901 s", token: (r) => resign(r, { lifetime: 901 }) },
    { name: "signed lifetime of a day", token: (r) => resign(r, { lifetime: 86_400 }) },
    { name: "no iat claim", token: (r) => resign(r, { noIat: true }) },
    {
      name: "expired",
      token: (r) => r,
      before: async () => env.clock.setTo(new Date(Date.now() + (db.cfg.accessTokenTtlSeconds + 5) * 1000)),
    },
    { name: "revoked session", token: (r) => r, before: async () => void (await db.pool.query("update oauth_sessions set revoked_at = now()")) },
    { name: "disabled user", token: (r) => r, before: async () => void (await db.pool.query("update users set status = 'disabled'")) },
  ];

  for (const c of cases) {
    it(`${c.name}: the same 401 and challenge on both versions, with a byte-identical body`, async () => {
      const real = (await fullFlow(env)).access_token;
      await c.before?.();
      const token = await c.token(real);
      const bodies: string[] = [];
      for (const v of VARIANTS) {
        const res = await call(v, token);
        refused(res);
        bodies.push(res.body);
      }
      expect(bodies[0]).toBe(bodies[1]);
    });
  }

  it("control: a signed lifetime of exactly 900 s is accepted on both versions", async () => {
    const real = (await fullFlow(env)).access_token;
    const token = await resign(real, { lifetime: 900 });
    for (const v of VARIANTS) expect((await call(v, token)).statusCode).toBe(200);
  });

  it("control: a valid token is accepted on both versions", async () => {
    const real = (await fullFlow(env)).access_token;
    for (const v of VARIANTS) expect((await call(v, real)).statusCode).toBe(200);
  });

  it("a refused legacy request never reaches the SDK: the guard answers before it", async () => {
    const real = (await fullFlow(env)).access_token;
    await db.pool.query("update users set status = 'disabled'");
    const res = await call("legacy", real);
    refused(res);
    // An SDK answer would be JSON-RPC (result or error) or an SSE frame; the guard's body carries neither.
    expect(res.body).not.toContain("jsonrpc");
    expect(res.body).not.toContain("data:");
  });
});
