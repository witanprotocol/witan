// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { assuranceLevel, getAgent, redirectHost, setAgentStatus } from "../../src/agents/registry.js";
import { CLIENT_ID, fullFlow, setupOAuth, type OAuthEnv } from "../helpers/oauth.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

describe("assurance level (REQ-PRIN-012)", () => {
  const c = (over: Partial<Parameters<typeof assuranceLevel>[0]>) => ({
    source: "registered" as const, tokenEndpointAuthMethod: "none" as const, redirectUris: ["http://localhost:8080/cb"], host: null, ...over,
  });
  it.each([
    ["a client that proves a key", c({ source: "cimd", host: "app.example", tokenEndpointAuthMethod: "private_key_jwt", redirectUris: ["https://app.example/cb"] }), "A1"],
    ["a pre-registered client with loopback-only redirects", c({}), "A3"],
    ["a metadata-document client with loopback-only redirects", c({ source: "cimd", host: "app.example" }), "A3"],
    ["a public metadata-document client with https redirects on its own host", c({ source: "cimd", host: "app.example", redirectUris: ["https://app.example/cb"] }), "A2"],
    // TC-POIS-006 run 6: the document's host includes its port, so the redirect is compared by origin, port and all.
    ["a public metadata-document client whose host has a port, with https redirects on that origin", c({ source: "cimd", host: "app.example:8446", redirectUris: ["https://app.example:8446/cb"] }), "A2"],
    ["the same with a redirect on the same host and another port", c({ source: "cimd", host: "app.example:8446", redirectUris: ["https://app.example:9000/cb"] }), "A4"],
    ["the same with a redirect on the host without the port", c({ source: "cimd", host: "app.example:8446", redirectUris: ["https://app.example/cb"] }), "A4"],
    ["the same with one redirect on another host",c({ source: "cimd", host: "app.example", redirectUris: ["https://app.example/cb", "https://evil.example/cb"] }), "A4"],
    ["a loopback redirect mixed with a remote one", c({ redirectUris: ["http://localhost:1/cb", "https://app.example/cb"] }), "A4"],
    ["a pre-registered public client with remote redirects (not in the table: weakest)", c({ redirectUris: ["https://app.example/cb"] }), "A4"],
    ["a client with no redirect URIs", c({ redirectUris: [] }), "A4"],
  ])("%s is %s", (_n, client, level) => {
    expect(assuranceLevel(client)).toBe(level);
  });

  it("takes a redirect host with its scheme, port-free, and a host-less URI as its scheme", () => {
    expect(redirectHost("http://localhost:8080/cb")).toBe("http://localhost");
    expect(redirectHost("https://app.example/cb")).toBe("https://app.example");
    expect(redirectHost("com.example.app:/cb")).toBe("com.example.app:");
  });
});

describe("agent registry at code redemption (REQ-PRIN-011, 022)", () => {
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
    await db.pool.query("delete from agents");
  });

  it("a redemption creates the entry as `new` with the right level, method and hosts", async () => {
    expect(await getAgent(db.pool, CLIENT_ID)).toBeNull();
    await fullFlow(env);
    const a = await getAgent(db.pool, CLIENT_ID);
    expect(a).toMatchObject({ status: "new", level: "A3", authMethod: "none", registration: "pre_registered", redirectHosts: ["http://localhost"] });
  });

  it("a later redemption leaves an existing entry, its status and its grants unchanged", async () => {
    await fullFlow(env);
    await db.pool.query("update agents set status = 'approved'");
    await db.pool.query("insert into agent_grants (client_id, selector, actions, effect) values ($1, 'org', '{read}', 'allow')", [CLIENT_ID]);
    await fullFlow(env);
    expect((await getAgent(db.pool, CLIENT_ID))?.status).toBe("approved");
    expect((await db.pool.query("select 1 from agent_grants")).rowCount).toBe(1);
  });

  it("a changed redirect host set resets the entry to `new`, removes its grants, and keeps `blocked` blocked", async () => {
    await fullFlow(env);
    await db.pool.query("update agents set status = 'approved', redirect_hosts = '{https://old.example}'");
    await db.pool.query("insert into agent_grants (client_id, selector, actions, effect) values ($1, 'org', '{read}', 'allow')", [CLIENT_ID]);
    await fullFlow(env);
    expect(await getAgent(db.pool, CLIENT_ID)).toMatchObject({ status: "new", redirectHosts: ["http://localhost"], level: "A3" });
    expect((await db.pool.query("select 1 from agent_grants")).rowCount).toBe(0);

    await db.pool.query("update agents set status = 'blocked', redirect_hosts = '{https://old.example}'");
    await db.pool.query("update oauth_sessions set revoked_at = null");
    await fullFlow(env);
    expect((await getAgent(db.pool, CLIENT_ID))?.status).toBe("blocked");
  });

  it("an MCP request never creates an entry", async () => {
    const tok = await fullFlow(env);
    await db.pool.query("delete from agents");
    const res = await env.app.inject({
      method: "POST",
      url: "/mcp",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${tok.access_token}` },
      payload: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
    expect(res.statusCode).not.toBe(500);
    expect(await getAgent(db.pool, CLIENT_ID)).toBeNull();
  });

  it("blocking an agent revokes its sessions: its access token stops working", async () => {
    const tok = await fullFlow(env);
    await expect(env.tokens.verifyAccessToken(tok.access_token)).resolves.toBeDefined();
    expect(await setAgentStatus(db.pool, CLIENT_ID, "blocked", env.clock.now())).toBe(true);
    await expect(env.tokens.verifyAccessToken(tok.access_token)).rejects.toThrow();
    expect(await setAgentStatus(db.pool, "unknown-client", "blocked", env.clock.now())).toBe(false);
  });
});
