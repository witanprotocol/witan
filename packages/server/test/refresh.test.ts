// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { Directory } from "../src/directory/types.js";
import { SESSION_LIFETIME_MS } from "../src/auth/sessions.js";
import { CLIENT_ID, fullFlow, setupOAuth, signIn, tokenRequest, type OAuthEnv, type TokenResponse } from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

describe("refresh tokens", () => {
  let db: TestDb;
  let env: OAuthEnv;
  let facts: Directory["facts"] | undefined;
  let tok: TokenResponse;

  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await env?.app.close();
    await db.stop();
  });
  beforeEach(async () => {
    await env?.app.close();
    facts = undefined;
    env = await setupOAuth(db, (d) => ({
      authenticate: (u, p) => d.authenticate(u, p),
      lookupAccount: (u) => d.lookupAccount(u),
      verifyPassword: (h, p) => d.verifyPassword(h, p),
      facts: (h) => (facts ? facts(h) : d.facts(h)),
    }));
    tok = await fullFlow(env);
  });

  const refresh = (token: string, clientId = CLIENT_ID) =>
    tokenRequest(env.app, { grant_type: "refresh_token", refresh_token: token, client_id: clientId });

  const revoke = (form: Record<string, string>) =>
    env.app.inject({
      method: "POST",
      url: "/revoke",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams(form).toString(),
    });

  it("rotates: a new refresh token and a working access token", async () => {
    const res = await refresh(tok.refresh_token);
    expect(res.statusCode).toBe(200);
    const next = res.json<TokenResponse>();
    expect(next.refresh_token).not.toBe(tok.refresh_token);
    expect(next.scope).toBe("witan");
    expect((await env.tokens.verifyAccessToken(next.access_token)).clientId).toBe(CLIENT_ID);
  });

  it("revokes the whole family when a rotated token is reused (TC-AUTH-012)", async () => {
    const next = (await refresh(tok.refresh_token)).json<TokenResponse>();
    const reuse = await refresh(tok.refresh_token);
    expect(reuse.statusCode).toBe(400);
    expect(reuse.json<{ error: string }>().error).toBe("invalid_grant");
    expect((await refresh(next.refresh_token)).statusCode).toBe(400);
    await expect(env.tokens.verifyAccessToken(next.access_token)).rejects.toThrow();
    await expect(env.tokens.verifyAccessToken(tok.access_token)).rejects.toThrow();
  });

  it("refuses a refresh token presented by another client", async () => {
    expect((await refresh(tok.refresh_token, "other")).statusCode).toBe(400);
  });

  it("refuses an unknown refresh token", async () => {
    expect((await refresh("not-a-token")).statusCode).toBe(400);
  });

  it("issues no token for a disabled user (TC-AUTH-010)", async () => {
    await db.pool.query("update users set status = 'disabled'");
    const res = await refresh(tok.refresh_token);
    expect(res.statusCode).toBe(400);
    expect(res.body).not.toContain("access_token");
  });

  it("issues no token for a deleted user (TC-AUTH-010)", async () => {
    await db.pool.query("delete from account_records");
    await db.pool.query("delete from persons");
    const res = await refresh(tok.refresh_token);
    expect(res.statusCode).toBe(400);
    expect(res.body).not.toContain("access_token");
  });

  it("answers with a server error and keeps the refresh token usable when the directory is unreachable (REQ-SEC-011)", async () => {
    facts = () => Promise.reject(new Error("directory down"));
    const down = await refresh(tok.refresh_token);
    expect(down.statusCode).toBe(503);
    expect(down.body).not.toContain("access_token");
    facts = undefined;
    expect((await refresh(tok.refresh_token)).statusCode).toBe(200);
  });

  it("stops refreshing after the absolute session lifetime (TC-AUTH-024)", async () => {
    env.clock.setTo(new Date(Date.now() + SESSION_LIFETIME_MS + 60_000));
    const res = await refresh(tok.refresh_token);
    expect(res.statusCode).toBe(400);
    expect(res.json<{ error: string }>().error).toBe("invalid_grant");
  });

  it("rejects access tokens and refresh tokens once the user signs out (TC-AUTH-023)", async () => {
    const cookie = await signIn(env.app);
    const second = await fullFlow(env);
    await expect(env.tokens.verifyAccessToken(second.access_token)).resolves.toBeTruthy();
    const page = await env.app.inject({ method: "GET", url: "/", headers: { cookie } });
    const csrfToken = /name="csrf" value="([^"]+)"/.exec(page.body)?.[1] ?? "";
    const csrfCookie = page.cookies.find((c) => c.name === "__Host-witan_csrf")?.value ?? "";
    const out = await env.app.inject({
      method: "POST",
      url: "/signout",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: `${cookie}; __Host-witan_csrf=${csrfCookie}` },
      payload: new URLSearchParams({ csrf: csrfToken }).toString(),
    });
    expect(out.statusCode).toBe(303);
    await expect(env.tokens.verifyAccessToken(second.access_token)).rejects.toThrow();
    await expect(env.tokens.verifyAccessToken(tok.access_token)).rejects.toThrow();
    expect((await refresh(tok.refresh_token)).statusCode).toBe(400);
  });

  it("revokes a family via /revoke (RFC 7009) and answers 200 for unknown tokens", async () => {
    expect((await revoke({ token: "nope", client_id: CLIENT_ID })).statusCode).toBe(200);
    expect((await revoke({ token: tok.refresh_token, client_id: CLIENT_ID })).statusCode).toBe(200);
    expect((await refresh(tok.refresh_token)).statusCode).toBe(400);
    await expect(env.tokens.verifyAccessToken(tok.access_token)).rejects.toThrow();
  });
});
