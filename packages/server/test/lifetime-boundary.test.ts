// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { SESSION_LIFETIME_MS } from "../src/auth/sessions.js";
import {
  CLIENT_ID,
  REDIRECT_URI,
  getCode,
  pkce,
  setupOAuth,
  signIn,
  tokenRequest,
  type OAuthEnv,
  type TokenResponse,
} from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

/** The 24 h sign-in limit, tested at the boundary (fix round 2, item 10; REQ-SEC-015, 016). */
describe("sign-in lifetime boundary", () => {
  let db: TestDb;
  let env: OAuthEnv;
  let start: number;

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
    start = Date.now();
  });

  const at = (offsetMs: number) => env.clock.setTo(new Date(start + offsetMs));
  const BEFORE = SESSION_LIFETIME_MS - 20_000;
  const AFTER = SESSION_LIFETIME_MS + 5_000;

  async function codeAt(cookie: string, offsetMs: number) {
    at(offsetMs);
    const { verifier, challenge } = pkce();
    const code = await getCode(env.app, cookie, {
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    return { code, verifier };
  }
  const redeem = (c: { code: string; verifier: string }) =>
    tokenRequest(env.app, {
      grant_type: "authorization_code",
      code: c.code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: c.verifier,
    });
  const refresh = (token: string) =>
    tokenRequest(env.app, { grant_type: "refresh_token", refresh_token: token, client_id: CLIENT_ID });

  it("code path: a code obtained just before 24 h cannot be redeemed after the boundary", async () => {
    const cookie = await signIn(env.app);
    const c = await codeAt(cookie, BEFORE);
    at(AFTER);
    const res = await redeem(c);
    expect(res.statusCode).toBe(400);
    expect(res.json<{ error: string }>().error).toBe("invalid_grant");
  });

  it("code path control: the same code redeems before the boundary", async () => {
    const cookie = await signIn(env.app);
    const c = await codeAt(cookie, BEFORE);
    at(BEFORE + 5_000);
    expect((await redeem(c)).statusCode).toBe(200);
  });

  it("family path: tokens from a code redeemed before the boundary stop working at it", async () => {
    const cookie = await signIn(env.app);
    const c = await codeAt(cookie, BEFORE);
    at(BEFORE + 1_000);
    const tok = (await redeem(c)).json<TokenResponse>();
    at(BEFORE + 5_000);
    const second = await refresh(tok.refresh_token);
    expect(second.statusCode).toBe(200);
    const rotated = second.json<TokenResponse>();
    await expect(env.tokens.verifyAccessToken(rotated.access_token)).resolves.toBeTruthy();
    at(AFTER);
    // The access token is still inside its own signed lifetime; only the family limit stops it.
    await expect(env.tokens.verifyAccessToken(rotated.access_token)).rejects.toThrow();
    expect((await refresh(rotated.refresh_token)).statusCode).toBe(400);
  });

  it("a code is not redeemable once its page session is revoked (binding at redemption)", async () => {
    const cookie = await signIn(env.app);
    const c = await codeAt(cookie, 0);
    await db.pool.query("update page_sessions set revoked_at = now() where revoked_at is null");
    const res = await redeem(c);
    expect(res.statusCode).toBe(400);
    expect(res.json<{ error: string }>().error).toBe("invalid_grant");
    // Refused before anything is consumed; the family insert guard alone would burn the code first.
    const { rows } = await db.pool.query<{ used_at: Date | null }>("select used_at from oauth_codes");
    expect(rows[0]?.used_at).toBeNull();
  });

  it("signing out revokes the families of that person (sign-out revoker)", async () => {
    const cookie = await signIn(env.app);
    const c = await codeAt(cookie, 0);
    const tok = (await redeem(c)).json<TokenResponse>();
    const { rows } = await db.pool.query<{ person_handle: string }>("select person_handle from persons limit 1");
    await env.sessions.revokeSessionsFor(rows[0]?.person_handle as never);
    await expect(env.tokens.verifyAccessToken(tok.access_token)).rejects.toThrow();
    expect((await refresh(tok.refresh_token)).statusCode).toBe(400);
  });

  it("signing out kills the person's outstanding codes (code revoker)", async () => {
    const cookie = await signIn(env.app);
    const c = await codeAt(cookie, 0);
    const { rows } = await db.pool.query<{ person_handle: string }>("select person_handle from persons limit 1");
    await env.sessions.revokeSessionsFor(rows[0]?.person_handle as never);
    const codes = await db.pool.query<{ used_at: Date | null }>("select used_at from oauth_codes");
    expect(codes.rows[0]?.used_at).not.toBeNull();
    expect((await redeem(c)).statusCode).toBe(400);
  });
});
