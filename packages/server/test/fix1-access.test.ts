// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Fix round 1, group 1: access control (disabled users, client auth methods, sign-out, sid storage).
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { decodeJwt } from "jose";
import type { Transport } from "../src/oauth/cimd.js";
import {
  CLIENT_ID,
  REDIRECT_URI,
  authorizeUrl,
  decide,
  fullFlow,
  getCode,
  openConsent,
  pkce,
  setupOAuth,
  signIn,
  tokenRequest,
  type OAuthEnv,
} from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

const INIT = JSON.stringify({
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } },
});

describe("fix round 1: access control", () => {
  let db: TestDb;
  let env: OAuthEnv;
  let cimdDoc: Record<string, unknown>;
  let directoryDown = false;

  const transport: Transport = async () => ({ status: 200, body: Buffer.from(JSON.stringify(cimdDoc)) });

  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await env?.app.close();
    await db.stop();
  });
  beforeEach(async () => {
    await env?.app.close();
    directoryDown = false;
    env = await setupOAuth(
      db,
      (d) => ({
        authenticate: (u, p) => d.authenticate(u, p),
        lookupAccount: (u) => d.lookupAccount(u),
        verifyPassword: (h, p) => d.verifyPassword(h, p),
        facts: (h) => (directoryDown ? Promise.reject(new Error("directory down")) : d.facts(h)),
      }),
      { lookup: async () => ["93.184.216.34"], transport },
    );
  });

  const mcp = (token: string) =>
    env.app.inject({
      method: "POST",
      url: "/mcp",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${token}` },
      payload: INIT,
    });

  async function signOut(cookie: string) {
    const home = await env.app.inject({ method: "GET", url: "/", headers: { cookie } });
    const csrf = /name="csrf" value="([^"]+)"/.exec(home.body)?.[1] ?? "";
    return env.app.inject({
      method: "POST",
      url: "/signout",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: `${cookie}; __Host-witan_csrf=${csrf}` },
      payload: new URLSearchParams({ csrf }).toString(),
    });
  }

  it("item 1: a disabled user is refused on /mcp with the existing token (REQ-SEC-014, 016)", async () => {
    const tok = await fullFlow(env);
    expect((await mcp(tok.access_token)).statusCode).toBe(200);
    await db.pool.query("update users set status = 'disabled'");
    expect((await mcp(tok.access_token)).statusCode).toBe(401);
    // The family is revoked too: re-enabling the user does not bring the old token back.
    await db.pool.query("update users set status = 'active'");
    expect((await mcp(tok.access_token)).statusCode).toBe(401);
  });

  it("item 1: a directory outage on /mcp fails closed with 503", async () => {
    const tok = await fullFlow(env);
    directoryDown = true;
    const res = await mcp(tok.access_token);
    expect(res.statusCode).toBe(503);
    expect(res.headers["www-authenticate"]).toBeUndefined();
    directoryDown = false;
    expect((await mcp(tok.access_token)).statusCode).toBe(200);
  });

  describe("item 2: client authentication method", () => {
    const CIMD_ID = "https://client.example/metadata.json";
    const params = () => {
      const p = pkce();
      return { client_id: CIMD_ID, redirect_uri: "https://client.example/cb", code_challenge: p.challenge, code_challenge_method: "S256" };
    };
    const doc = (method: string) => ({
      client_id: CIMD_ID,
      client_name: "Keyed",
      redirect_uris: ["https://client.example/cb"],
      token_endpoint_auth_method: method,
    });

    it("refuses a client that declares private_key_jwt at /authorize with a clear error", async () => {
      cimdDoc = doc("private_key_jwt");
      const cookie = await signIn(env.app);
      const res = await env.app.inject({ method: "GET", url: authorizeUrl(params()), headers: { cookie } });
      expect(res.statusCode).toBe(400);
      expect(res.body).toContain("private_key_jwt");
      expect(res.body).not.toContain('name="decision"');
    });

    it("refuses any other declared method", async () => {
      cimdDoc = doc("client_secret_basic");
      const cookie = await signIn(env.app);
      const res = await env.app.inject({ method: "GET", url: authorizeUrl(params()), headers: { cookie } });
      expect(res.statusCode).toBe(400);
      expect(res.body).not.toContain('name="decision"');
    });

    it("still serves a client that declares none", async () => {
      cimdDoc = doc("none");
      const cookie = await signIn(env.app);
      const res = await env.app.inject({ method: "GET", url: authorizeUrl(params()), headers: { cookie } });
      expect(res.statusCode).toBe(200);
      expect(res.body).toContain('name="decision"');
    });

    it("does not advertise private_key_jwt", async () => {
      const res = await env.app.inject({ method: "GET", url: "/.well-known/oauth-authorization-server" });
      expect(res.json<{ token_endpoint_auth_methods_supported: string[] }>().token_endpoint_auth_methods_supported).toEqual(["none"]);
    });

    it.each([
      ["redirect address", { redirect_uris: ["https://client.example/other"] }, 400, "invalid_grant"],
      ["authentication method", { token_endpoint_auth_method: "private_key_jwt" }, 401, "invalid_client"],
    ])("a code is redeemed only against the client document as it stands then: %s", async (_what, change, status, error) => {
      cimdDoc = doc("none");
      const cookie = await signIn(env.app);
      const p = pkce();
      const code = await getCode(env.app, cookie, { ...params(), code_challenge: p.challenge });
      cimdDoc = { ...doc("none"), ...change };
      const res = await tokenRequest(env.app, {
        grant_type: "authorization_code",
        code,
        redirect_uri: "https://client.example/cb",
        client_id: CIMD_ID,
        code_verifier: p.verifier,
      });
      expect(res.statusCode).toBe(status);
      expect(res.json<{ error: string }>().error).toBe(error);
      const made = await db.pool.query<{ n: string }>(
        "select (select count(*) from oauth_sessions) + (select count(*) from agents where client_id = $1) as n",
        [CIMD_ID],
      );
      expect(Number(made.rows[0]?.n)).toBe(0);
    });

    it("binds the method to the family: a refresh cannot downgrade", async () => {
      const tok = await fullFlow(env);
      expect((await db.pool.query<{ auth_method: string }>("select auth_method from oauth_sessions")).rows[0]?.auth_method).toBe("none");
      await db.pool.query("update oauth_sessions set auth_method = 'private_key_jwt'");
      const res = await tokenRequest(env.app, { grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id: CLIENT_ID });
      expect(res.statusCode).toBe(400);
      expect(res.json<{ error: string }>().error).toBe("invalid_grant");
    });

    it("binds the method to the code: a code bound to another method is refused", async () => {
      const cookie = await signIn(env.app);
      const p = pkce();
      const code = await getCode(env.app, cookie, {
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        code_challenge: p.challenge,
        code_challenge_method: "S256",
      });
      await db.pool.query("update oauth_codes set auth_method = 'private_key_jwt'");
      const res = await tokenRequest(env.app, {
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: p.verifier,
      });
      expect(res.statusCode).toBe(401);
      expect(res.json<{ error: string }>().error).toBe("invalid_client");
    });
  });

  describe("item 3: sign-out", () => {
    const params = () => {
      const p = pkce();
      return { p, q: { client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" } };
    };
    const redeem = (code: string, verifier: string) =>
      tokenRequest(env.app, {
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: verifier,
      });

    it("a code issued before sign-out cannot be redeemed after it", async () => {
      const cookie = await signIn(env.app);
      const { p, q } = params();
      const code = await getCode(env.app, cookie, q);
      expect((await signOut(cookie)).statusCode).toBe(303);
      const res = await redeem(code, p.verifier);
      expect(res.statusCode).toBe(400);
      expect(res.json<{ error: string }>().error).toBe("invalid_grant");
    });

    it("a code is bound to a live originating page session even without sign-out", async () => {
      const cookie = await signIn(env.app);
      const { p, q } = params();
      const code = await getCode(env.app, cookie, q);
      await db.pool.query("update page_sessions set revoked_at = now()");
      expect((await redeem(code, p.verifier)).statusCode).toBe(400);
    });

    it("sign-out kills access tokens and refresh tokens", async () => {
      const cookie = await signIn(env.app);
      const { p, q } = params();
      const code = await getCode(env.app, cookie, q);
      const tok = (await redeem(code, p.verifier)).json<{ access_token: string; refresh_token: string }>();
      expect((await mcp(tok.access_token)).statusCode).toBe(200);
      await signOut(cookie);
      expect((await mcp(tok.access_token)).statusCode).toBe(401);
      const r = await tokenRequest(env.app, { grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id: CLIENT_ID });
      expect(r.statusCode).toBe(400);
    });

    it("is one transaction: a failing revoker leaves everything live", async () => {
      const cookie = await signIn(env.app);
      const session = await env.sessions.getPageSession(cookie.split("=")[1] ?? "");
      if (!session) throw new Error("no session");
      env.sessions.addRevoker(() => Promise.reject(new Error("boom")));
      await expect(env.sessions.revokeSessionsFor(session.handle)).rejects.toThrow("boom");
      const left = await db.pool.query<{ n: number }>("select count(*)::int as n from page_sessions where revoked_at is null");
      expect(left.rows[0]?.n).toBe(1);
    });

    it("the family ends at the originating sign-in's 24 h limit, not at the last refresh", async () => {
      const first = await fullFlow(env);
      const HOUR = 3600_000;
      const start = Date.now();
      env.clock.setTo(new Date(start + 23 * HOUR));
      const r1 = await tokenRequest(env.app, { grant_type: "refresh_token", refresh_token: first.refresh_token, client_id: CLIENT_ID });
      expect(r1.statusCode).toBe(200);
      env.clock.setTo(new Date(start + 25 * HOUR));
      const r2 = await tokenRequest(env.app, {
        grant_type: "refresh_token",
        refresh_token: r1.json<{ refresh_token: string }>().refresh_token,
        client_id: CLIENT_ID,
      });
      expect(r2.statusCode).toBe(400);
    });

    it("a code redeemed after the originating page session expired is refused", async () => {
      const cookie = await signIn(env.app);
      const { p, q } = params();
      const consent = await openConsent(env.app, cookie, q);
      const res = await decide(env.app, cookie, consent);
      const code = new URL(String(res.headers["location"])).searchParams.get("code") ?? "";
      env.clock.setTo(new Date(Date.now() + 25 * 3600_000));
      expect((await redeem(code, p.verifier)).statusCode).toBe(400);
    });
  });

  it("item 4: the session id is stored only as a hash (TC-AUTH-012)", async () => {
    const tok = await fullFlow(env);
    const sid = String(decodeJwt(tok.access_token)["sid"]);
    const dump = JSON.stringify([
      (await db.pool.query("select * from oauth_sessions")).rows,
      (await db.pool.query("select * from oauth_codes")).rows,
      (await db.pool.query("select * from oauth_refresh_tokens")).rows,
      (await db.pool.query("select * from page_sessions")).rows,
    ]);
    expect(sid).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(dump).not.toContain(sid);
    expect(dump).not.toContain(tok.refresh_token);
    expect((await mcp(tok.access_token)).statusCode).toBe(200);
  });
});
