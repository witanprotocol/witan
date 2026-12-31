// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync } from "node:fs";
import { runner } from "node-pg-migrate";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { Pool } from "pg";
import { AuditUnavailable, type Audit } from "../../src/audit/index.js";
import { assuranceLevel, getAgent, recordRedemption, redirectHost, setAgentStatus } from "../../src/agents/registry.js";
import { runItemMigrations } from "../../src/db/migrate.js";
import type { Client } from "../../src/oauth/clients.js";
import { registerClient } from "../../src/oauth/clients.js";
import { CLIENT_ID, REDIRECT_URI, fullFlow, getCode, openConsent, pkce, setupOAuth, signIn, tokenRequest, type OAuthEnv } from "../helpers/oauth.js";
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

  // REQ-PRIN-022 (spec PR #18): a host is taken with its scheme and port, a URI without a port counting with its scheme's default port.
  it("takes a redirect host with its scheme and port, the default port counting as no port, and a host-less URI as its scheme", () => {
    expect(redirectHost("http://localhost:8080/cb")).toBe("http://localhost:8080");
    expect(redirectHost("https://app.example/cb")).toBe("https://app.example");
    expect(redirectHost("https://app.example:443/cb")).toBe("https://app.example");
    expect(redirectHost("https://app.example:8443/cb")).toBe("https://app.example:8443");
    expect(redirectHost("http://app.example:80/cb")).toBe("http://app.example");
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
    expect(a).toMatchObject({ status: "new", level: "A3", authMethod: "none", registration: "pre_registered", redirectHosts: ["http://localhost:8080"] });
  });

  it("a redirect URI that moves to another port of the same host resets the entry and removes its grants (REQ-PRIN-022, Kai N-F1)", async () => {
    await fullFlow(env);
    await db.pool.query("update agents set status = 'approved'");
    await db.pool.query("insert into agent_grants (client_id, selector, actions, effect) values ($1, 'org', '{read}', 'allow')", [CLIENT_ID]);
    await registerClient(db.pool, { clientId: CLIENT_ID, name: "Test Client", redirectUris: ["http://localhost:9090/cb"] });
    const cookie = await signIn(env.app);
    const { verifier, challenge } = pkce();
    const code = await getCode(env.app, cookie, { client_id: CLIENT_ID, redirect_uri: "http://localhost:9090/cb", code_challenge: challenge, code_challenge_method: "S256" });
    const redeemed = await tokenRequest(env.app, { grant_type: "authorization_code", code, redirect_uri: "http://localhost:9090/cb", client_id: CLIENT_ID, code_verifier: verifier });
    expect(redeemed.statusCode).toBe(200);
    expect(await getAgent(db.pool, CLIENT_ID)).toMatchObject({ status: "new", redirectHosts: ["http://localhost:9090"] });
    expect((await db.pool.query("select 1 from agent_grants")).rowCount).toBe(0);
  });

  it("a later redemption leaves an existing entry, its status and its grants unchanged", async () => {
    await fullFlow(env);
    await db.pool.query("update agents set status = 'approved'");
    await db.pool.query("insert into agent_grants (client_id, selector, actions, effect) values ($1, 'org', '{read}', 'allow')", [CLIENT_ID]);
    await fullFlow(env);
    expect((await getAgent(db.pool, CLIENT_ID))?.status).toBe("approved");
    expect((await db.pool.query("select 1 from agent_grants")).rowCount).toBe(1);
  });

  it("a changed redirect host set resets the entry to `new`, snapshots then removes its grants but a deny on `private`, keeps the earlier values, and keeps `blocked` blocked", async () => {
    await fullFlow(env);
    await db.pool.query("update agents set status = 'approved', redirect_hosts = '{https://old.example}'");
    // A deny on `private` is the one grant a reset keeps, and it is no part of what the reset removed (REQ-PRIN-022, #109); an allow there goes, as does a deny elsewhere.
    await db.pool.query(
      "insert into agent_grants (client_id, selector, actions, effect) values ($1, 'org', '{read}', 'allow'), ($1, 'org', '{propose}', 'deny'), ($1, 'private', '{write_private}', 'allow'), ($1, 'private', '{read,delete}', 'deny')",
      [CLIENT_ID],
    );
    const KEPT = [{ selector: "private", actions: ["read", "delete"], effect: "deny" }];
    const stored = async () => (await db.pool.query("select selector, actions, effect from agent_grants where client_id = $1", [CLIENT_ID])).rows;
    await fullFlow(env);
    expect(await getAgent(db.pool, CLIENT_ID)).toMatchObject({ status: "new", redirectHosts: ["http://localhost:8080"], level: "A3" });
    expect(await stored()).toEqual(KEPT);
    // Plan Task 11 (Kai I4, Uma I6, Q3): the earlier method and hosts, the time, and the removed grants are kept for the admin page.
    const entry = (await db.pool.query("select earlier_auth_method, earlier_redirect_hosts, reset_at is not null as reset, return_status from agents where client_id = $1", [CLIENT_ID])).rows[0];
    expect(entry).toEqual({ earlier_auth_method: "none", earlier_redirect_hosts: ["https://old.example"], reset: true, return_status: null });
    expect((await db.pool.query("select selector, actions, effect from agent_grants_before_reset where client_id = $1 order by selector, effect", [CLIENT_ID])).rows).toEqual([
      { selector: "org", actions: ["read"], effect: "allow" },
      { selector: "org", actions: ["propose"], effect: "deny" },
      { selector: "private", actions: ["write_private"], effect: "allow" },
    ]);

    // A blocked agent gets no code, so the comparison is made where the person asks for one (REQ-SEC-086): the block stays, the entry is reset.
    const cookie = await signIn(env.app);
    const { challenge } = pkce();
    await db.pool.query("update agents set status = 'blocked', return_status = 'approved', redirect_hosts = '{https://old.example}'");
    await db.pool.query("insert into agent_grants (client_id, selector, actions, effect) values ($1, 'org', '{propose}', 'allow')", [CLIENT_ID]);
    const consent = await openConsent(env.app, cookie, { client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: challenge, code_challenge_method: "S256" });
    expect(consent.res.statusCode).toBe(403);
    expect(await getAgent(db.pool, CLIENT_ID)).toMatchObject({ status: "blocked", redirectHosts: ["http://localhost:8080"] });
    expect(await stored()).toEqual(KEPT);
    // A reset of a blocked entry makes `new` the status an unblock returns it to (REQ-AUTHZ-044 item 5); the next reset replaces the snapshot.
    expect((await db.pool.query("select return_status from agents where client_id = $1", [CLIENT_ID])).rows[0]).toEqual({ return_status: "new" });
    expect((await db.pool.query("select actions from agent_grants_before_reset where client_id = $1", [CLIENT_ID])).rows).toEqual([{ actions: ["propose"] }]);
  });

  it("the migration puts the deny on `private` an earlier release removed back in force, for every entry not approved since its reset, and leaves every other earlier grant offered (#109)", async () => {
    const dir = new URL("../../migrations", import.meta.url).pathname;
    const files = readdirSync(dir).filter((f) => f.endsWith(".sql")).sort();
    const at = files.findIndex((f) => f.endsWith("_reset_keeps_private_deny.sql"));
    expect(at).toBeGreaterThan(0);
    await runner({ databaseUrl: db.cfg.databaseUrl, dir, direction: "down", count: files.length - at, migrationsTable: "pgmigrations", log: () => undefined });
    const orgId = (await db.pool.query<{ org_id: string }>("select org_id from org")).rows[0]?.org_id as string;
    for (const [id, status, returns] of [["c-new", "new", null], ["c-blocked-new", "blocked", "new"], ["c-blocked-approved", "blocked", "approved"], ["c-approved", "approved", null]] as const) {
      await db.pool.query("insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level, status, return_status) values ($1, $2, 'client_id_metadata', 'none', '{}', 'A2', $3, $4)", [id, orgId, status, returns]);
      // Two rows of one deny, from a reset more than 90 days ago.
      await db.pool.query(
        `insert into agent_grants_before_reset (client_id, selector, actions, effect, removed_at)
         values ($1, 'private', '{read}', 'deny', now() - interval '200 days'), ($1, 'private', '{read}', 'deny', now() - interval '200 days'), ($1, 'private', '{delete}', 'allow', now()), ($1, 'org', '{read}', 'deny', now())`,
        [id],
      );
    }
    await runItemMigrations(db.cfg);
    const of = async (table: string) => (await db.pool.query<{ g: string }>(`select concat_ws(' ', client_id, selector, actions, effect) as g from ${table} order by 1`)).rows.map((r) => r.g);
    expect(await of("agent_grants")).toEqual(["c-blocked-new private {read} deny", "c-new private {read} deny"]);
    const left = (await of("agent_grants_before_reset")).filter((g) => !g.endsWith("private {delete} allow") && !g.endsWith("org {read} deny"));
    expect(left).toEqual(["c-approved", "c-approved", "c-blocked-approved", "c-blocked-approved"].map((id) => `${id} private {read} deny`));
    expect(await of("agent_grants_before_reset")).toHaveLength(12);
  });

  // Rex-5: the reset (grant removal, then the entry's update) is one transaction, so a failure part-way leaves the entry as it was, grants included.
  it.each([
    ["the grant removal", /delete from agent_grants/],
    ["the snapshot of the grants", /insert into agent_grants_before_reset/],
    ["the entry update", /update agents set earlier_auth_method/],
  ])("a failure of %s leaves the entry and its grants as they were", async (_n, failing) => {
    await fullFlow(env);
    await db.pool.query("update agents set status = 'approved'");
    await db.pool.query("insert into agent_grants (client_id, selector, actions, effect) values ($1, 'org', '{read}', 'allow')", [CLIENT_ID]);
    const orgId = (await getAgent(db.pool, CLIENT_ID))?.orgId as string;
    const broken = {
      query: (...a: unknown[]) => (db.pool.query as (...x: unknown[]) => unknown)(...a),
      connect: async () => {
        const c = await db.pool.connect();
        const q = c.query.bind(c) as (...x: unknown[]) => Promise<unknown>;
        const release = c.release.bind(c);
        (c as unknown as { query: unknown }).query = (...a: unknown[]) =>
          typeof a[0] === "string" && failing.test(a[0]) ? Promise.reject(new Error("injected")) : q(...a);
        // The client goes back to the shared pool unpatched, so a later test does not meet the injected failure.
        (c as unknown as { release: unknown }).release = (err?: unknown) => {
          delete (c as unknown as { query?: unknown }).query;
          delete (c as unknown as { release?: unknown }).release;
          return release(err as Error | boolean | undefined);
        };
        return c;
      },
    } as unknown as Pool;
    const moved: Client = { clientId: CLIENT_ID, name: "n", redirectUris: ["http://localhost:9090/cb"], host: null, source: "registered", tokenEndpointAuthMethod: "none" };
    await expect(recordRedemption(broken, orgId, moved)).rejects.toThrow("injected");
    expect(await getAgent(db.pool, CLIENT_ID)).toMatchObject({ status: "approved", redirectHosts: ["http://localhost:8080"] });
    expect((await db.pool.query("select 1 from agent_grants")).rowCount).toBe(1);
  });

  // CI no-egress, rebuild phase: right after the database restarts, the serving lock is not yet taken again, so the audit log refuses (AuditUnavailable
  // "serving_lock"). A redemption that resets nothing writes no record and must not need it; a reset still does, and fails closed with nothing changed.
  it("a redemption that resets nothing succeeds while the audit log is unavailable; a reset fails closed and changes nothing", async () => {
    await fullFlow(env);
    await db.pool.query("update agents set status = 'approved'");
    await db.pool.query("insert into agent_grants (client_id, selector, actions, effect) values ($1, 'org', '{read}', 'allow')", [CLIENT_ID]);
    const orgId = (await getAgent(db.pool, CLIENT_ID))?.orgId as string;
    const down = {
      beginFloor: () => Promise.reject(new AuditUnavailable("serving_lock")),
      append: () => Promise.reject(new Error("append without a floor")),
      afterCommit: () => Promise.resolve(),
      newActionId: () => { throw new Error("no action ID without a floor"); },
    } as unknown as Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">;
    const same: Client = { clientId: CLIENT_ID, name: "n", redirectUris: ["http://localhost:8080/cb"], host: null, source: "registered", tokenEndpointAuthMethod: "none" };
    await expect(recordRedemption(db.pool, orgId, same, { audit: down })).resolves.toBeUndefined();
    const moved: Client = { ...same, redirectUris: ["http://localhost:9090/cb"] };
    await expect(recordRedemption(db.pool, orgId, moved, { audit: down })).rejects.toBeInstanceOf(AuditUnavailable);
    expect(await getAgent(db.pool, CLIENT_ID)).toMatchObject({ status: "approved", redirectHosts: ["http://localhost:8080"] });
    expect((await db.pool.query("select 1 from agent_grants")).rowCount).toBe(1);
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

  it("every block keeps the status the entry returns to, the seam's included, and a blocked entry without one is refused (Kai M1)", async () => {
    await fullFlow(env);
    const row = async () => (await db.pool.query("select status, return_status from agents where client_id = $1", [CLIENT_ID])).rows[0];
    await db.pool.query("update agents set status = 'new', return_status = null where client_id = $1", [CLIENT_ID]);
    expect(await setAgentStatus(db.pool, CLIENT_ID, "blocked", env.clock.now())).toBe(true);
    expect(await row()).toEqual({ status: "blocked", return_status: "new" });
    expect(await setAgentStatus(db.pool, CLIENT_ID, "blocked", env.clock.now())).toBe(true);
    expect(await row(), "blocking a blocked entry keeps where it returns to").toEqual({ status: "blocked", return_status: "new" });
    expect(await setAgentStatus(db.pool, CLIENT_ID, "approved", env.clock.now())).toBe(true);
    expect(await row()).toEqual({ status: "approved", return_status: null });
    expect(await setAgentStatus(db.pool, CLIENT_ID, "blocked", env.clock.now())).toBe(true);
    expect(await row()).toEqual({ status: "blocked", return_status: "approved" });
    await expect(db.pool.query("update agents set return_status = null where client_id = $1", [CLIENT_ID])).rejects.toThrow(/agents_return_status/);
    await expect(db.pool.query("update agents set status = 'new' where client_id = $1", [CLIENT_ID])).rejects.toThrow(/agents_return_status/);
  });
});
