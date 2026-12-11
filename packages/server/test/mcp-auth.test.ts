// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { SignJWT, generateKeyPair } from "jose";
import { createTokenService } from "../src/oauth/tokens.js";
import { fullFlow, setupOAuth, type OAuthEnv } from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

const CHALLENGE =
  'Bearer resource_metadata="http://localhost:3000/.well-known/oauth-protected-resource", scope="witan"';

describe("MCP endpoint behind the token check", () => {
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
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const rpc = (method: string, id: number | undefined = 1, params: Record<string, unknown> = {}) => ({
    jsonrpc: "2.0",
    method,
    ...(id === undefined ? {} : { id }),
    params,
  });
  const INIT = rpc("initialize", 1, {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "t", version: "0" },
  });

  /** The legacy (2025-era) fallback answers over SSE: read the JSON-RPC message from the `data:` line. */
  const rpcJson = (res: { body: string }) => {
    const data = res.body.split("\n").find((l) => l.startsWith("data:"));
    return JSON.parse(data ? data.slice(5) : res.body);
  };

  function post(body: unknown, token?: string) {
    return env.app.inject({
      method: "POST",
      url: "/mcp",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      payload: JSON.stringify(body),
    });
  }

  it("TC-AUTH-001: no token gives 401 with the resource metadata challenge", async () => {
    const res = await post(INIT);
    expect(res.statusCode).toBe(401);
    expect(res.headers["www-authenticate"]).toBe(CHALLENGE);
  });

  it("rejects a malformed Authorization header and a non-bearer scheme the same way", async () => {
    const a = await env.app.inject({ method: "POST", url: "/mcp", headers: { authorization: "Basic abc" }, payload: "{}" });
    const b = await post(INIT, "not-a-jwt");
    expect(a.statusCode).toBe(401);
    expect(b.statusCode).toBe(401);
    expect(a.body).toBe(b.body);
  });

  it("TC-AUTH-002: a token from another issuer gives 401 and the same body as no token", async () => {
    const foreign = createTokenService({
      cfg: { ...db.cfg, publicBaseUrl: new URL("http://other.example") },
      pool: db.pool,
      clock: env.clock,
      signer: env.signer,
    });
    const good = await fullFlow(env);
    const other = await foreign.issueAccessToken({
      handle: "ph_x" as never,
      clientId: "test-client",
      sid: "A".repeat(43),
      orgId: "an-org-id",
    });
    const none = await post(INIT);
    const res = await post(INIT, other);
    expect(res.statusCode).toBe(401);
    expect(res.headers["www-authenticate"]).toBe(CHALLENGE);
    expect(res.body).toBe(none.body);
    expect((await post(INIT, good.access_token)).statusCode).toBe(200);
  });

  it("TC-AUTH-003: a token for another audience or signed by another key gives 401 and an identical body", async () => {
    const { privateKey } = await generateKeyPair("ES256");
    const now = Math.floor(Date.now() / 1000);
    const wrongAud = await new SignJWT({ client_id: "test-client", org: "an-org-id", sid: "x", scope: "witan" })
      .setProtectedHeader({ alg: "ES256", kid: "k", typ: "at+jwt" })
      .setIssuer("http://localhost:3000")
      .setAudience("http://localhost:3000/other")
      .setSubject("ph_x")
      .setJti("j")
      .setIssuedAt(now)
      .setExpirationTime(now + 60)
      .sign(privateKey);
    const none = await post(INIT);
    const res = await post(INIT, wrongAud);
    expect(res.statusCode).toBe(401);
    expect(res.headers["www-authenticate"]).toBe(CHALLENGE);
    expect(res.body).toBe(none.body);
  });

  it("an expired token gives 401 and an identical body", async () => {
    const tok = await fullFlow(env);
    env.clock.setTo(new Date(Date.now() + (db.cfg.accessTokenTtlSeconds + 5) * 1000));
    const none = await post(INIT);
    const res = await post(INIT, tok.access_token);
    expect(res.statusCode).toBe(401);
    expect(res.headers["www-authenticate"]).toBe(CHALLENGE);
    expect(res.body).toBe(none.body);
  });

  it("a revoked session gives 401 immediately, before the token expires", async () => {
    const tok = await fullFlow(env);
    expect((await post(INIT, tok.access_token)).statusCode).toBe(200);
    await db.pool.query("update oauth_sessions set revoked_at = now()");
    const res = await post(INIT, tok.access_token);
    expect(res.statusCode).toBe(401);
    expect(res.headers["www-authenticate"]).toBe(CHALLENGE);
  });

  it("a valid token completes initialize, which names the alpha release version (Q-16), and tools/list returns []", async () => {
    const tok = await fullFlow(env);
    const init = await post(INIT, tok.access_token);
    expect(init.statusCode).toBe(200);
    expect(rpcJson(init).result.serverInfo).toEqual({ name: "witan", version: "0.1.0-alpha.1" });
    const list = await post(rpc("tools/list", 2), tok.access_token);
    expect(list.statusCode).toBe(200);
    expect(rpcJson(list).result.tools).toEqual([]);
  });

  it("a tool call is refused as an unknown tool, never executed", async () => {
    const tok = await fullFlow(env);
    const res = await post(rpc("tools/call", 3, { name: "brain_get", arguments: {} }), tok.access_token);
    expect(rpcJson(res).error).toBeDefined();
    expect(rpcJson(res).result).toBeUndefined();
  });

  it("GET and DELETE on /mcp are 405 (stateless, no server stream)", async () => {
    const tok = await fullFlow(env);
    const headers = { authorization: `Bearer ${tok.access_token}`, accept: "text/event-stream" };
    expect((await env.app.inject({ method: "GET", url: "/mcp", headers })).statusCode).toBe(405);
    expect((await env.app.inject({ method: "DELETE", url: "/mcp", headers })).statusCode).toBe(405);
  });

  it("GET without a token is 401, not 405", async () => {
    expect((await env.app.inject({ method: "GET", url: "/mcp" })).statusCode).toBe(401);
  });

  it("database down mid-request gives 503 and no body content, not a 401 or an answer", async () => {
    const tok = await fullFlow(env);
    const err = Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" });
    vi.spyOn(db.pool, "query").mockRejectedValue(err);
    const res = await post(rpc("tools/list", 2), tok.access_token);
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ error: "unavailable" });
    expect(res.headers["www-authenticate"]).toBeUndefined();
  });
});
