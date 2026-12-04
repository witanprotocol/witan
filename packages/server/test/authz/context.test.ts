// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ContextRejected, ContextUnavailable, establishContext, type ContextDeps } from "../../src/authz/context.js";
import type { Pdp } from "../../src/authz/pdp.js";
import type { PersonHandle } from "../../src/directory/types.js";
import type { TokenContext } from "../../src/oauth/tokens.js";
import { addAgent, addGrant, makeWorld, type World } from "../helpers/authz.js";
import { ManualClock } from "../helpers/keys.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

// The per-request context (Task 4 design; REQ-AUTHZ-043, REQ-TOOL-009, 013).
describe("request context", () => {
  let db: TestDb;
  let w: World;
  let serving = true;
  const clock = new ManualClock();

  const token = (handle: string, clientId: string, orgId = w.orgId): TokenContext => ({ handle: handle as PersonHandle, clientId, sessionId: "sess-1", orgId, tokenId: "jti" });
  const deps = (over: Partial<ContextDeps> = {}): ContextDeps => ({ pool: db.app, directory: w.directory, keys: { serving: () => serving }, clock, ...over });

  beforeAll(async () => {
    db = await startTestDb();
    w = await makeWorld(db.pool);
    await addAgent(db.pool, w.orgId, "ag-new", "new");
    await addAgent(db.pool, w.orgId, "ag-org", "approved");
    await addGrant(db.pool, "ag-org", { selector: "org", actions: ["read"], effect: "allow" });
    await addGrant(db.pool, "ag-org", { selector: "groups", actions: ["read"], effect: "allow" });
    await addAgent(db.pool, w.orgId, "ag-blocked", "blocked");
  });
  afterAll(async () => {
    await db.stop();
  });

  it("builds the readable scope set (user AND agent) and applies the row-level security settings in one repeatable read transaction", async () => {
    const ctx = await establishContext(deps(), token(w.alice, "ag-org"));
    try {
      expect(ctx.readable.scopeIds).toEqual([w.scopes.org, w.scopes.fin].sort());
      expect(ctx.readable.privateReadable).toBe(true);
      expect(ctx.privateScopeId).toBe(w.scopes.priv.alice);
      expect(ctx.person).toBe(w.alice);
      expect(ctx.agent).toBe("ag-org");
      const s = await ctx.client.query<Record<string, string>>(
        `select current_setting('witan.person') as person, current_setting('witan.own_scope') as own, current_setting('witan.private_scope') as priv,
                current_setting('witan.read_scopes') as scopes, current_setting('transaction_isolation') as iso`,
      );
      expect(s.rows[0]).toEqual({ person: w.alice, own: w.scopes.priv.alice, priv: w.scopes.priv.alice, scopes: [w.scopes.org, w.scopes.fin].sort().join(","), iso: "repeatable read" });
    } finally {
      await ctx.abort();
    }
  });

  it("a new agent reads nothing but the private scope, so no group or org scope is readable", async () => {
    const ctx = await establishContext(deps(), token(w.alice, "ag-new"));
    try {
      expect(ctx.readable).toEqual({ scopeIds: [], privateReadable: true });
    } finally {
      await ctx.abort();
    }
  });

  it("bob, with no group, gets the org scope only, whatever the agent may read", async () => {
    const ctx = await establishContext(deps(), token(w.bob, "ag-org"));
    try {
      expect(ctx.readable.scopeIds).toEqual([w.scopes.org]);
    } finally {
      await ctx.abort();
    }
  });

  it("creates the caller's private scope on first need, as the app role", async () => {
    const handle = "ph_newcomer_0000000000000000";
    const p = await db.pool.query<{ id: string }>("insert into persons (person_handle) values ($1) returning id", [handle]);
    await db.pool.query("insert into users (person_id, username, password_hash) values ($1, 'newcomer', 'x')", [p.rows[0]?.id]);
    expect((await db.pool.query("select 1 from scopes where owner_handle = $1", [handle])).rowCount).toBe(0);
    const ctx = await establishContext(deps(), token(handle, "ag-new"));
    try {
      expect(ctx.privateScopeId).toMatch(/^sc_[0-9a-z]{26}$/);
      expect((await db.pool.query("select kind from scopes where owner_handle = $1", [handle])).rows).toEqual([{ kind: "private" }]);
    } finally {
      await ctx.abort();
    }
    const again = await establishContext(deps(), token(handle, "ag-new"));
    expect(again.privateScopeId).toBe(ctx.privateScopeId);
    await again.abort();
  });

  it("a request can see published rows only through the settings it was given", async () => {
    await db.pool.query(
      `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, writer_handle, agent_written, trust_level, version_number, dek_id, body)
       values ('iv_ctx_pub', 'it_ctx', $1, $2, 'org', 'published', $3, false, 'unreviewed', 1, 'dk_ctx', '\\x00')`,
      [w.orgId, w.scopes.org, w.carol],
    );
    const withOrg = await establishContext(deps(), token(w.bob, "ag-org"));
    const noOrg = await establishContext(deps(), token(w.bob, "ag-new"));
    try {
      expect((await withOrg.versionRefs(["iv_ctx_pub"])).map((r) => r.id)).toEqual(["iv_ctx_pub"]);
      expect(await noOrg.versionRefs(["iv_ctx_pub"])).toEqual([]);
    } finally {
      await withOrg.abort();
      await noOrg.abort();
    }
  });

  describe("rejected (HTTP 401)", () => {
    it("a disabled user", async () => {
      await expect(establishContext(deps(), token(w.dan, "ag-org"))).rejects.toBeInstanceOf(ContextRejected);
    });
    it("a blocked agent", async () => {
      await expect(establishContext(deps(), token(w.alice, "ag-blocked"))).rejects.toBeInstanceOf(ContextRejected);
    });
    it("an agent with no registry entry", async () => {
      await expect(establishContext(deps(), token(w.alice, "ag-never-seen"))).rejects.toBeInstanceOf(ContextRejected);
    });
    it("a token for another organisation", async () => {
      await expect(establishContext(deps(), token(w.alice, "ag-org", "org_other"))).rejects.toBeInstanceOf(ContextRejected);
    });
    it("a person the directory does not know reads as disabled", async () => {
      await expect(establishContext(deps(), token("ph_unknown_000000000000000000", "ag-org"))).rejects.toBeInstanceOf(ContextRejected);
    });
  });

  describe("unavailable (a tool result, never an HTTP 5xx)", () => {
    it("when the key service is not serving", async () => {
      serving = false;
      try {
        await expect(establishContext(deps(), token(w.alice, "ag-org"))).rejects.toBeInstanceOf(ContextUnavailable);
      } finally {
        serving = true;
      }
    });

    it("when the decision point cannot decide", async () => {
      const broken = (pdp: Pdp): Pdp => ({ ...pdp, health: async () => Promise.reject(new Error("down")) });
      await expect(establishContext(deps({ wrapPdp: broken }), token(w.alice, "ag-org"))).rejects.toBeInstanceOf(ContextUnavailable);
      const unhealthy = (pdp: Pdp): Pdp => ({ ...pdp, health: async () => false });
      await expect(establishContext(deps({ wrapPdp: unhealthy }), token(w.alice, "ag-org"))).rejects.toBeInstanceOf(ContextUnavailable);
    });

    it("when a Resource Search page fails, with the transaction rolled back and the connection released", async () => {
      const failing = (pdp: Pdp): Pdp => ({ ...pdp, searchResources: async () => Promise.reject(new Error("page failed")) });
      await expect(establishContext(deps({ wrapPdp: failing }), token(w.alice, "ag-org"))).rejects.toBeInstanceOf(ContextUnavailable);
      expect(db.app.idleCount).toBe(db.app.totalCount); // nothing is left checked out
    });

    it("when the embedder is down, for the calls that need it only", async () => {
      const health = { embedder: () => false };
      await expect(establishContext(deps({ health }), token(w.alice, "ag-org"), { embedder: true })).rejects.toBeInstanceOf(ContextUnavailable);
      const ok = await establishContext(deps({ health }), token(w.alice, "ag-org"), {});
      await ok.abort();
    });

    it("when the projection is not ready, for search only", async () => {
      const health = { projection: () => false };
      await expect(establishContext(deps({ health }), token(w.alice, "ag-org"), { projection: true })).rejects.toBeInstanceOf(ContextUnavailable);
      const ok = await establishContext(deps({ health }), token(w.alice, "ag-org"), { embedder: true });
      await ok.abort();
    });

    it("reports the same way whichever check failed: no message, nothing about the person", async () => {
      const e = await establishContext(deps({ wrapPdp: (p) => ({ ...p, health: async () => false }) }), token(w.alice, "ag-org")).catch((x: unknown) => x);
      expect(e).toBeInstanceOf(ContextUnavailable);
      expect((e as Error).message).toBe("");
    });
  });

  it("commit and abort release the connection once, and either may follow the other", async () => {
    const before = db.app.totalCount;
    const ctx = await establishContext(deps(), token(w.alice, "ag-org"));
    await ctx.commit();
    await ctx.abort();
    await ctx.commit();
    expect(db.app.idleCount).toBe(db.app.totalCount);
    expect(db.app.totalCount).toBeGreaterThanOrEqual(before);
  });

  // Final review round 1 (Rex-1): a connection whose last query timed out on the client side may still have a transaction open on the server. It is
  // destroyed (`release(error)`), never handed to the next request.
  describe("a connection that failed on its last query is destroyed, not returned to the pool", () => {
    /** The app pool, where the connections handed out reject the queries `fails` names, and record how they were released. */
    const stalling = (fails: (sql: string) => boolean) => {
      const releases: unknown[] = [];
      const pool = {
        query: (...a: unknown[]) => (db.app.query as (...x: unknown[]) => unknown)(...a),
        connect: async () => {
          const c = await db.app.connect();
          const query = c.query.bind(c) as (...x: unknown[]) => unknown;
          const release = c.release.bind(c);
          (c as unknown as { query: unknown }).query = (sql: unknown, ...rest: unknown[]) =>
            typeof sql === "string" && fails(sql) ? Promise.reject(new Error("Query read timeout")) : query(sql, ...rest);
          (c as unknown as { release: unknown }).release = (err?: Error | boolean) => {
            releases.push(err);
            Object.assign(c, { query, release }); // the patched methods must not outlive this checkout when the pool keeps the connection
            release(err);
          };
          return c;
        },
      } as unknown as ContextDeps["pool"];
      return { pool, releases };
    };

    it("when the commit fails", async () => {
      const { pool, releases } = stalling((sql) => sql === "commit");
      const ctx = await establishContext(deps({ pool }), token(w.alice, "ag-org"));
      await expect(ctx.commit()).rejects.toThrow("Query read timeout");
      expect(releases).toHaveLength(1);
      expect(releases[0]).toBeTruthy();
    });

    it("when the rollback fails", async () => {
      const { pool, releases } = stalling((sql) => sql === "rollback");
      const ctx = await establishContext(deps({ pool }), token(w.alice, "ag-org"));
      await expect(ctx.abort()).rejects.toThrow("Query read timeout");
      expect(releases).toHaveLength(1);
      expect(releases[0]).toBeTruthy();
    });

    it("when the context fails to build and the rollback after it fails too", async () => {
      const { pool, releases } = stalling((sql) => sql === "rollback");
      const failing = (pdp: Pdp): Pdp => ({ ...pdp, health: async () => false });
      await expect(establishContext(deps({ pool, wrapPdp: failing }), token(w.alice, "ag-org"))).rejects.toBeInstanceOf(ContextUnavailable);
      expect(releases).toHaveLength(1);
      expect(releases[0]).toBeTruthy();
    });

    it("when the private scope cannot be created and the rollback fails", async () => {
      const handle = "ph_stalled_00000000000000000";
      const p = await db.pool.query<{ id: string }>("insert into persons (person_handle) values ($1) returning id", [handle]);
      await db.pool.query("insert into users (person_id, username, password_hash) values ($1, 'stalled', 'x')", [p.rows[0]?.id]);
      const { pool, releases } = stalling((sql) => sql === "rollback" || sql === "commit");
      await expect(establishContext(deps({ pool }), token(handle, "ag-new"))).rejects.toBeInstanceOf(ContextUnavailable);
      expect(releases).toHaveLength(1);
      expect(releases[0]).toBeTruthy();
    });

    it("a connection that finished cleanly is returned as it was", async () => {
      const { pool, releases } = stalling(() => false);
      const ctx = await establishContext(deps({ pool }), token(w.alice, "ag-org"));
      await ctx.commit();
      expect(releases).toEqual([undefined]);
    });
  });
});
