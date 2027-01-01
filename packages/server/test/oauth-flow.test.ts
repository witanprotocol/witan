// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { decodeJwt } from "jose";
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
import { setAgentStatus } from "../src/agents/registry.js";
import { registerClient } from "../src/oauth/clients.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

describe("authorization code flow", () => {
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

  const good = () => {
    const p = pkce();
    return { p, params: { client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" } };
  };

  it("sends an anonymous browser to sign in and back", async () => {
    const res = await env.app.inject({ method: "GET", url: authorizeUrl(good().params) });
    expect(res.statusCode).toBe(302);
    const loc = new URL(String(res.headers["location"]), "http://localhost:3000");
    expect(loc.pathname).toBe("/signin");
    expect(loc.searchParams.get("return_to")).toContain("/authorize?");
  });

  it("rejects a request without PKCE with an error redirect carrying state and iss (TC-AUTH-017)", async () => {
    const cookie = await signIn(env.app);
    const { params } = good();
    const res = await env.app.inject({
      method: "GET",
      url: authorizeUrl({ client_id: params.client_id, redirect_uri: params.redirect_uri, state: "xyz" }),
      headers: { cookie },
    });
    expect(res.statusCode).toBe(302);
    const loc = new URL(String(res.headers["location"]));
    expect(loc.origin + loc.pathname).toBe(REDIRECT_URI);
    expect(loc.searchParams.get("error")).toBe("invalid_request");
    expect(loc.searchParams.get("state")).toBe("xyz");
    expect(loc.searchParams.get("iss")).toBe("http://localhost:3000");
  });

  it("rejects the plain challenge method (TC-AUTH-017)", async () => {
    const cookie = await signIn(env.app);
    const { params } = good();
    const res = await env.app.inject({
      method: "GET",
      url: authorizeUrl({ ...params, code_challenge_method: "plain" }),
      headers: { cookie },
    });
    expect(new URL(String(res.headers["location"])).searchParams.get("error")).toBe("invalid_request");
  });

  it("rejects a redirect URI that differs by one character, without redirecting to it", async () => {
    const cookie = await signIn(env.app);
    const { params } = good();
    const res = await env.app.inject({
      method: "GET",
      url: authorizeUrl({ ...params, redirect_uri: `${REDIRECT_URI}x` }),
      headers: { cookie },
    });
    expect(res.statusCode).toBe(400);
    expect(res.headers["location"]).toBeUndefined();
  });

  it("rejects an unknown client without redirecting", async () => {
    const cookie = await signIn(env.app);
    const { params } = good();
    const res = await env.app.inject({ method: "GET", url: authorizeUrl({ ...params, client_id: "nobody" }), headers: { cookie } });
    expect(res.statusCode).toBe(400);
    expect(res.headers["location"]).toBeUndefined();
  });

  it("rejects a resource that is not this server's MCP endpoint", async () => {
    const cookie = await signIn(env.app);
    const { params } = good();
    const res = await env.app.inject({
      method: "GET",
      url: authorizeUrl({ ...params, resource: "https://other.example/mcp" }),
      headers: { cookie },
    });
    expect(new URL(String(res.headers["location"])).searchParams.get("error")).toBe("invalid_target");
  });

  it("shows the client name, its host and says the agent acts as the user, with no scope choice (TC-AUTH-016, 025)", async () => {
    const cookie = await signIn(env.app);
    const consent = await openConsent(env.app, cookie, good().params);
    expect(consent.res.statusCode).toBe(200);
    expect(consent.res.body).toContain("Test Client");
    expect(consent.res.body).toContain("localhost:8080");
    expect(consent.res.body).toMatch(/act as you/i);
    expect(consent.res.body).not.toMatch(/type="checkbox"|<select|name="scope"/);
    expect(consent.res.headers["cache-control"]).toBe("no-store");
  });

  it("refuses the consent POST without a CSRF token", async () => {
    const cookie = await signIn(env.app);
    const consent = await openConsent(env.app, cookie, good().params);
    const res = await env.app.inject({
      method: "POST",
      url: "/authorize",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie },
      payload: new URLSearchParams({ ...consent.fields, decision: "approve" }).toString(),
    });
    expect(res.statusCode).toBe(403);
  });

  it("says at the consent step that a blocked agent is blocked, and issues it no code or token (REQ-SEC-086)", async () => {
    const first = await fullFlow(env);
    const cookie = await signIn(env.app);
    const { p, params } = good();
    const openedBefore = await openConsent(env.app, cookie, params);
    const codeBefore = await getCode(env.app, cookie, params);
    await setAgentStatus(db.pool, CLIENT_ID, "blocked", env.clock.now()); // leaves the unused code, as an admin's block does not
    const codes = async () => Number((await db.pool.query<{ n: string }>("select count(*) as n from oauth_codes")).rows[0]?.n);
    const issued = await codes();

    // Someone not signed in is sent to sign in, as for any agent.
    const anonymous = await env.app.inject({ method: "GET", url: authorizeUrl(params) });
    expect(anonymous.statusCode).toBe(302);
    expect(anonymous.body).not.toContain("blocked");

    const consent = await openConsent(env.app, cookie, params);
    expect(consent.res.statusCode).toBe(403);
    expect(consent.res.body).toContain("An administrator has blocked this application");
    expect(consent.res.body).toContain("Ask an administrator");
    expect(consent.res.body).not.toContain('value="approve"');
    const back = new URL(String((await decide(env.app, cookie, consent, "deny")).headers["location"]));
    expect(back.searchParams.get("error")).toBe("access_denied");
    expect(back.searchParams.get("code")).toBeNull();

    // An approval posted anyway, from the page opened before the block too, ends on the same words and no code.
    for (const page of [openedBefore, await openConsent(env.app, cookie, params)]) {
      const res = await decide(env.app, cookie, page, "approve");
      expect(res.statusCode).toBe(403);
      expect(res.headers["location"]).toBeUndefined();
      expect(res.body).toContain("An administrator has blocked this application");
    }
    expect(await codes()).toBe(issued);

    const forms: Record<string, string>[] = [
      { grant_type: "authorization_code", code: codeBefore, redirect_uri: REDIRECT_URI, client_id: CLIENT_ID, code_verifier: p.verifier },
      { grant_type: "refresh_token", refresh_token: first.refresh_token, client_id: CLIENT_ID },
    ];
    for (const form of forms) {
      const res = await tokenRequest(env.app, form);
      expect(res.statusCode, form.grant_type).toBe(400);
      expect(res.json<{ error: string }>().error, form.grant_type).toBe("invalid_grant");
    }
    expect((await db.pool.query("select 1 from oauth_sessions where revoked_at is null")).rowCount).toBe(0);
    await setAgentStatus(db.pool, CLIENT_ID, "new", env.clock.now()); // the registry outlives the reset between tests

    // A family that is live while the entry is blocked (started before this rule) refreshes nothing: the status is set without ending the sessions.
    const live = await fullFlow(env);
    await db.pool.query("update agents set status = 'blocked', return_status = 'new' where client_id = $1", [CLIENT_ID]);
    const stale = await tokenRequest(env.app, { grant_type: "refresh_token", refresh_token: live.refresh_token, client_id: CLIENT_ID });
    expect(stale.json<{ error: string }>().error).toBe("invalid_grant");
    expect((await db.pool.query("select 1 from oauth_sessions where revoked_at is null")).rowCount).toBe(0);
    await setAgentStatus(db.pool, CLIENT_ID, "new", env.clock.now());
  });

  it("answers access_denied when the user declines", async () => {
    const cookie = await signIn(env.app);
    const consent = await openConsent(env.app, cookie, good().params);
    const res = await decide(env.app, cookie, consent, "deny");
    const loc = new URL(String(res.headers["location"]));
    expect(loc.searchParams.get("error")).toBe("access_denied");
    expect(loc.searchParams.get("iss")).toBe("http://localhost:3000");
  });

  it("issues a token with the required claims and exactly the scope witan (TC-AUTH-004, 019, 025)", async () => {
    // Whatever scope was asked for, including values that must be ignored.
    const tok = await fullFlow(env, { scope: "read admin offline_access S-fin" });
    expect(tok.token_type).toBe("Bearer");
    expect(tok.scope).toBe("witan");
    expect(tok.expires_in).toBeLessThanOrEqual(900);
    expect(tok.refresh_token).toBeTruthy();
    const claims = decodeJwt(tok.access_token);
    const { rows } = await db.pool.query<{ person_handle: string }>("select person_handle from persons limit 1");
    expect(claims.iss).toBe("http://localhost:3000");
    expect(claims.aud).toBe("http://localhost:3000/mcp");
    expect(claims.sub).toBe(rows[0]?.person_handle);
    expect(claims.sub).not.toBe("ana");
    expect(claims["client_id"]).toBe(CLIENT_ID);
    expect(claims["org"]).toBeTruthy();
    expect(claims["sid"]).toBeTruthy();
    expect(claims.jti).toBeTruthy();
    expect(claims["scope"]).toBe("witan");
    expect((claims.exp ?? 0) - (claims.iat ?? 0)).toBeLessThanOrEqual(900);
    for (const forbidden of ["groups", "roles", "grants", "scopes", "email", "username", "name"]) {
      expect(claims).not.toHaveProperty(forbidden);
    }
    // No scope requested at all gives the same.
    expect((await fullFlow(env)).scope).toBe("witan");
  });

  it("verifies its own access tokens", async () => {
    const tok = await fullFlow(env);
    const ctx = await env.tokens.verifyAccessToken(tok.access_token);
    expect(ctx.clientId).toBe(CLIENT_ID);
  });

  it("accepts a code once; a second exchange fails and revokes what the first produced", async () => {
    const cookie = await signIn(env.app);
    const { p, params } = good();
    const code = await getCode(env.app, cookie, params);
    const form = {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: p.verifier,
    };
    const first = await tokenRequest(env.app, form);
    expect(first.statusCode).toBe(200);
    const second = await tokenRequest(env.app, form);
    expect(second.statusCode).toBe(400);
    expect(second.json<{ error: string }>().error).toBe("invalid_grant");
    await expect(env.tokens.verifyAccessToken(first.json<{ access_token: string }>().access_token)).rejects.toThrow();
  });

  it("rejects a wrong verifier, a different redirect URI and a different client at the token endpoint", async () => {
    const cookie = await signIn(env.app);
    const { p, params } = good();
    const base = { grant_type: "authorization_code", redirect_uri: REDIRECT_URI, client_id: CLIENT_ID, code_verifier: p.verifier };
    for (const bad of [{ code_verifier: pkce().verifier }, { redirect_uri: `${REDIRECT_URI}/x` }, { client_id: "other" }]) {
      const code = await getCode(env.app, cookie, params);
      const res = await tokenRequest(env.app, { ...base, code, ...bad });
      expect(res.statusCode).toBe(400);
      expect(res.body).not.toContain("access_token");
    }
  });

  it("refuses a code whose redirect URI the client no longer lists, and starts no session", async () => {
    const cookie = await signIn(env.app);
    const { p, params } = good();
    const code = await getCode(env.app, cookie, params);
    await registerClient(db.pool, { clientId: CLIENT_ID, name: "Test Client", redirectUris: ["http://localhost:8080/other"] });
    const res = await tokenRequest(env.app, {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: p.verifier,
    });
    expect(res.statusCode).toBe(400);
    expect(res.json<{ error: string }>().error).toBe("invalid_grant");
    const families = await db.pool.query<{ n: string }>("select count(*) as n from oauth_sessions");
    expect(Number(families.rows[0]?.n)).toBe(0);
  });

  it("refuses client_credentials and unknown grants (TC-AUTH-018)", async () => {
    const res = await tokenRequest(env.app, { grant_type: "client_credentials", client_id: CLIENT_ID });
    expect(res.statusCode).toBe(400);
    expect(res.json<{ error: string }>().error).toBe("unsupported_grant_type");
  });

  it("sends the token response with no-store", async () => {
    const cookie = await signIn(env.app);
    const { p, params } = good();
    const code = await getCode(env.app, cookie, params);
    const res = await tokenRequest(env.app, {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: p.verifier,
    });
    expect(res.headers["cache-control"]).toBe("no-store");
  });

  it("stores codes and refresh tokens only as hashes (TC-AUTH-012)", async () => {
    const cookie = await signIn(env.app);
    const { p, params } = good();
    const code = await getCode(env.app, cookie, params);
    const res = await tokenRequest(env.app, {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: p.verifier,
    });
    const refresh = res.json<{ refresh_token: string }>().refresh_token;
    const dump = JSON.stringify([
      (await db.pool.query("select * from oauth_codes")).rows,
      (await db.pool.query("select * from oauth_refresh_tokens")).rows,
    ]);
    expect(dump).not.toContain(code);
    expect(dump).not.toContain(refresh);
  });
});
