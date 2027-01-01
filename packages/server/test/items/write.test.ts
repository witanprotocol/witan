// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { establishContext, type ContextDeps, type RequestCtx } from "../../src/authz/context.js";
import { runtimeConfig } from "../../src/db/roles.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { openVersions } from "../../src/items/sealing.js";
import { WriteUnavailable, writeVersion, type WriteInput } from "../../src/items/write.js";
import { createKeyringStore, type KeyringStore } from "../../src/keyring/store.js";
import type { TokenContext } from "../../src/oauth/tokens.js";
import { addAgent, addGrant, makeWorld, type World } from "../helpers/authz.js";
import { noReadAudit, openContext, permitFor, seedVersion } from "../helpers/items.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";
import { FakeEmbedder } from "../helpers/search.js";

// The single write path (Task 5; REQ-TOOL-101 to 104, REQ-PROV-005, 007, 011, 012, REQ-SEC-050, 070, REQ-AUTHZ-043).
describe("write path", () => {
  let k: Keyed;
  let w: World;
  let appRing: KeyringStore;
  let kr: pg.Pool;
  const embedder = new FakeEmbedder();

  beforeAll(async () => {
    k = await startKeyed();
    w = await makeWorld(k.db.pool);
    appRing = createKeyringStore(runtimeConfig(k.db.cfg));
    kr = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(kr);
    await k.db.pool.query("insert into oauth_clients (client_id, client_name, redirect_uris) values ('ag-prop', 'Planner Bot', '{http://localhost/cb}')");
    await addAgent(k.db.pool, w.orgId, "ag-new", "new");
    await addAgent(k.db.pool, w.orgId, "ag-prop", "approved");
    await addGrant(k.db.pool, "ag-prop", { selector: "groups", actions: ["read", "propose"], effect: "allow" });
    await addGrant(k.db.pool, "ag-prop", { selector: "org", actions: ["read", "propose"], effect: "allow" });
    await addAgent(k.db.pool, w.orgId, "ag-nowrite", "approved");
    await addGrant(k.db.pool, "ag-nowrite", { selector: "private", actions: ["write_private"], effect: "deny" });
    await addAgent(k.db.pool, w.orgId, "ag-noread", "approved");
    await addGrant(k.db.pool, "ag-noread", { selector: "private", actions: ["read"], effect: "deny" });
  });
  afterAll(async () => {
    await kr.end();
    await appRing.close();
    await k.stop();
  });
  beforeEach(async () => {
    await k.db.pool.query("delete from readlog.entries");
  });

  const token = (handle: string, clientId: string): TokenContext => ({ handle: handle as PersonHandle, clientId, sessionId: "sess-1", orgId: w.orgId, tokenId: "jti" });
  const cdeps = (): ContextDeps => ({ pool: k.db.app, directory: w.directory, keys: k.keys, clock: k.clock, readAudit: noReadAudit });
  const ctxFor = (person: string, agent: string): Promise<RequestCtx> => establishContext(cdeps(), token(person, agent));
  const deps = () => ({ keys: k.keys, ring: appRing, clock: k.clock, embedder });
  const input = (over: Partial<WriteInput> = {}): WriteInput => ({ title: "Plan", content: "The plan.", label: null, sources: [], ...over });
  const count = async (sql: string, values: unknown[] = []) => Number((await k.db.pool.query<{ n: string }>(sql, values)).rows[0]?.n);
  const dataKeys = async () => Number((await kr.query<{ n: string }>("select count(*) as n from item_data_keys")).rows[0]?.n);
  const versions = () => count("select count(*) as n from item_versions");
  const pub = () => seedVersion({ keys: k.keys, ring: appRing, pool: k.db.pool }, { orgId: w.orgId, scopeId: w.scopes.fin, scopeKind: "group", status: "published", writer: w.carol, versionNumber: 1 });

  /** A request context whose database session fails the statements matching `fault`. */
  function faulty(ctx: RequestCtx, fault: RegExp): RequestCtx {
    const real = ctx.client.query.bind(ctx.client) as (...a: unknown[]) => Promise<unknown>;
    const client = new Proxy(ctx.client, {
      get(t, p, r) {
        if (p === "query") {
          return (...a: unknown[]) => {
            if (typeof a[0] === "string" && fault.test(a[0])) return Promise.reject(new Error("injected fault"));
            return real(...a);
          };
        }
        return Reflect.get(t, p, r) as unknown;
      },
    });
    return { ...ctx, client };
  }

  it("stores a private version: sealed, with its agent and writer set by the server, its event and its read log entry", async () => {
    const ctx = await ctxFor(w.alice, "ag-prop");
    const r = await writeVersion(ctx, deps(), input({ title: "Secret title", content: "Secret content", label: "finance" }));
    if (r.kind !== "written") throw new Error("expected a write");
    expect(r).toMatchObject({ status: "private", scopeId: w.scopes.priv.alice, targetScopeId: null, body: { title: "Secret title", content: "Secret content", label: "finance", external: [] } });
    const row = (await k.db.pool.query("select * from item_versions where id = $1", [r.versionId])).rows[0];
    expect(row).toMatchObject({
      org_id: w.orgId, scope_id: w.scopes.priv.alice, scope_kind: "private", status: "private", target_scope_id: null, writer_handle: w.alice,
      agent_client_id: "ag-prop", agent_level: "A3", agent_name: "Planner Bot", agent_written: true, trust_level: "unreviewed", version_number: null, item_id: r.itemId,
    });
    expect(new Date(row.created_at as string).getTime()).toBe(k.clock.now().getTime());
    expect((row.body as Buffer).toString("latin1")).not.toContain("Secret");
    expect(await appRing.getDataKey(row.dek_id as string, "person")).not.toBeNull();
    // The projection row is committed with the version (REQ-RET-010), and holds only a tsvector and an embedding.
    expect(await count("select count(*) as n from search.entries where version_id = $1", [r.versionId])).toBe(1);
    expect((await k.db.pool.query("select event, actor_handle from version_events where version_id = $1", [r.versionId])).rows).toEqual([{ event: "write", actor_handle: w.alice }]);
    expect(await count("select count(*) as n from proposals where version_id = $1", [r.versionId])).toBe(0);
    expect((await k.db.pool.query("select person_handle, version_id, recorded_scope_id from readlog.entries")).rows).toEqual([
      { person_handle: w.alice, version_id: r.versionId, recorded_scope_id: w.scopes.priv.alice },
    ]);
    // Committed before the result: visible to another connection, and readable again through the open path.
    const ref = { id: r.versionId, scopeId: r.scopeId, status: "private", writerHandle: w.alice, targetScopeId: null };
    const opened = await openVersions([permitFor(ref, w.alice)], openContext({ ...deps(), pool: k.db.pool, app: k.db.app }));
    expect(opened.opened.get(r.versionId)?.content).toBe("Secret content");
  });

  it("records the name the registry holds for a client from its metadata document, and no name when it holds none (REQ-PROV-013, TC-AUTH-058 (b))", async () => {
    // The column holds 200 code points, counted as code points (migration 0078): 399 UTF-16 code units fit, 201 code points do not.
    const kept = `x${"\u{1F600}".repeat(199)}`;
    await expect(k.db.pool.query("update agents set client_name = $2 where client_id = $1", ["ag-new", `${kept}x`])).rejects.toThrow(/agents_client_name_check/);
    for (const name of [kept, null]) {
      await k.db.pool.query("update agents set client_name = $2 where client_id = $1", ["ag-new", name]);
      const r = await writeVersion(await ctxFor(w.alice, "ag-new"), deps(), input());
      if (r.kind !== "written") throw new Error("expected a write");
      expect((await k.db.pool.query("select agent_name from item_versions where id = $1", [r.versionId])).rows).toEqual([{ agent_name: name }]);
    }
  });

  it("stores a proposal as pending in the writer's private scope, with its proposal row and both events", async () => {
    const ctx = await ctxFor(w.alice, "ag-prop");
    const r = await writeVersion(ctx, deps(), input({ targetScopeId: w.scopes.fin }));
    if (r.kind !== "written") throw new Error("expected a write");
    expect(r).toMatchObject({ status: "pending", scopeId: w.scopes.priv.alice, targetScopeId: w.scopes.fin });
    expect((await k.db.pool.query("select scope_id, status, target_scope_id, target_scope_kind from item_versions where id = $1", [r.versionId])).rows).toEqual([
      { scope_id: w.scopes.priv.alice, status: "pending", target_scope_id: w.scopes.fin, target_scope_kind: "group" },
    ]);
    expect((await k.db.pool.query("select writer_handle, target_scope_id, state from proposals where version_id = $1", [r.versionId])).rows).toEqual([
      { writer_handle: w.alice, target_scope_id: w.scopes.fin, state: "open" },
    ]);
    expect((await k.db.pool.query("select event from version_events where version_id = $1 order by id", [r.versionId])).rows.map((e) => e.event)).toEqual(["write", "propose"]);
    expect((await k.db.pool.query("select recorded_scope_id from readlog.entries")).rows).toEqual([{ recorded_scope_id: w.scopes.priv.alice }]);
  });

  it("also stores when the agent holds write_private but not read on private (REQ-TOOL-104), and returns what the caller sent", async () => {
    const ctx = await ctxFor(w.alice, "ag-noread");
    expect(ctx.readable.privateReadable).toBe(false);
    const r = await writeVersion(ctx, deps(), input({ title: "Mine" }));
    if (r.kind !== "written") throw new Error("expected a write");
    expect(r.body.title).toBe("Mine");
    expect(await count("select count(*) as n from item_versions where id = $1 and writer_handle = $2", [r.versionId, w.alice])).toBe(1);
  });

  describe("answers not_found, and stores nothing in either database, when", () => {
    const nothingStored = async (run: () => Promise<unknown>) => {
      const snapshot = async () => ({ v: await versions(), d: await dataKeys(), s: await count("select count(*) as n from version_sources"), r: await count("select count(*) as n from readlog.entries") });
      const before = await snapshot();
      expect(await run()).toEqual({ kind: "not_found" });
      expect(await snapshot()).toEqual(before);
    };

    it("the agent holds no write_private on private", async () => {
      await nothingStored(async () => writeVersion(await ctxFor(w.alice, "ag-nowrite"), deps(), input()));
    });

    it.each([
      ["a scope the person is not a member of", () => w.scopes.other],
      ["a scope that does not exist", () => "sc_00000000000000000000000000"],
      ["another person's private scope", () => w.scopes.priv.alice],
    ])("the target is %s", async (_n, target) => {
      await nothingStored(async () => writeVersion(await ctxFor(w.bob, "ag-prop"), deps(), input({ targetScopeId: target() })));
    });

    it("the agent may not propose (a new agent holds only the private defaults)", async () => {
      await nothingStored(async () => writeVersion(await ctxFor(w.alice, "ag-new"), deps(), input({ targetScopeId: w.scopes.fin })));
    });

    it("a cited version is another person's private version, does not exist, or is another writer's pending version", async () => {
      const env = { keys: k.keys, ring: appRing, pool: k.db.pool };
      const bobs = await seedVersion(env, { orgId: w.orgId, scopeId: w.scopes.priv.bob, scopeKind: "private", status: "private", writer: w.bob });
      const pend = await seedVersion(env, { orgId: w.orgId, scopeId: w.scopes.priv.carol, scopeKind: "private", status: "pending", writer: w.carol, targetScopeId: w.scopes.fin, targetScopeKind: "group" });
      for (const id of [bobs.id, "iv_00000000000000000000000000", pend.id]) {
        await nothingStored(async () => writeVersion(await ctxFor(w.alice, "ag-prop"), deps(), input({ sources: [{ type: "item", itemId: id }] })));
      }
    });
  });

  it("keeps the declared citations in order across item and external ones, and records the declared sources", async () => {
    const cited = await pub();
    const ctx = await ctxFor(w.alice, "ag-prop");
    const r = await writeVersion(
      ctx,
      deps(),
      input({
        sources: [
          { type: "external", uri: "https://example.com/a", title: "A" },
          { type: "item", itemId: cited.id },
          { type: "external", uri: "https://example.com/b" },
        ],
      }),
    );
    if (r.kind !== "written") throw new Error("expected a write");
    expect((await k.db.pool.query("select position, kind, cited_version_id from version_citations where version_id = $1 order by position", [r.versionId])).rows).toEqual([
      { position: 1, kind: "item", cited_version_id: cited.id },
    ]);
    expect(r.body.external).toEqual([
      { position: 0, uri: "https://example.com/a", title: "A" },
      { position: 2, uri: "https://example.com/b" },
    ]);
    expect((await k.db.pool.query("select source_version_id, recorded_scope_id, kind from version_sources where version_id = $1", [r.versionId])).rows).toEqual([
      { source_version_id: cited.id, recorded_scope_id: w.scopes.fin, kind: "declared" },
    ]);
  });

  it("records a version read through one agent as an observed source of a write through another, and keeps it after the window", async () => {
    const read = await pub();
    await k.db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, $2, $3)", [w.alice, read.id, w.scopes.fin]); // read through ag-prop
    const r = await writeVersion(await ctxFor(w.alice, "ag-new"), deps(), input()); // written through ag-new, which cannot even read the group scope
    if (r.kind !== "written") throw new Error("expected a write");
    const rows = () => k.db.pool.query("select source_version_id, recorded_scope_id, kind from version_sources where version_id = $1", [r.versionId]);
    expect((await rows()).rows).toEqual([{ source_version_id: read.id, recorded_scope_id: w.scopes.fin, kind: "observed" }]);
    await k.db.pool.query("delete from readlog.entries where version_id = $1", [read.id]); // the window has passed: the entry is gone
    expect((await rows()).rows).toEqual([{ source_version_id: read.id, recorded_scope_id: w.scopes.fin, kind: "observed" }]);
  });

  describe("fails with unavailable, and stores nothing, when", () => {
    const snapshot = async () => ({
      v: await versions(),
      d: await dataKeys(),
      r: await count("select count(*) as n from readlog.entries"),
      e: await count("select count(*) as n from search.entries"),
    });
    const nothingStored = async (run: () => Promise<unknown>) => {
      const before = await snapshot();
      await expect(run()).rejects.toBeInstanceOf(WriteUnavailable);
      expect(await snapshot()).toEqual(before);
    };

    it("the read log cannot be written (REQ-SEC-070 item 2)", async () => {
      await nothingStored(async () => writeVersion(faulty(await ctxFor(w.alice, "ag-prop"), /insert into readlog\.entries/), deps(), input()));
    });

    it("the projection row cannot be written: the version is not stored either", async () => {
      await nothingStored(async () => writeVersion(faulty(await ctxFor(w.alice, "ag-prop"), /insert into search\.entries/), deps(), input()));
    });

    it("the embedder is down: nothing is stored in either database, not even the data key", async () => {
      embedder.fail = true;
      try {
        await nothingStored(async () => writeVersion(await ctxFor(w.alice, "ag-prop"), deps(), input()));
      } finally {
        embedder.fail = false;
      }
    });

    it("the source chain cannot be recorded (REQ-PROV-012)", async () => {
      const read = await pub();
      await k.db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, $2, $3)", [w.alice, read.id, w.scopes.fin]);
      await nothingStored(async () => writeVersion(faulty(await ctxFor(w.alice, "ag-prop"), /insert into version_sources/), deps(), input()));
    });

    it("an item store insert fails after the keyring write: the data key is removed again", async () => {
      await nothingStored(async () => writeVersion(faulty(await ctxFor(w.alice, "ag-prop"), /insert into version_events/), deps(), input()));
    });

    it("the key service stops serving between the context and the write", async () => {
      const ctx = await ctxFor(w.alice, "ag-prop");
      k.clock.advanceMinutes(20);
      try {
        await nothingStored(async () => writeVersion(ctx, deps(), input()));
      } finally {
        await k.keys.tick();
      }
    });

    it("the commit is refused by the server (a definite rollback): the data key is removed again", async () => {
      const ctx = await ctxFor(w.alice, "ag-prop");
      const refused: RequestCtx = {
        ...ctx,
        async commit() {
          await ctx.abort();
          throw new pg.DatabaseError("could not serialize access", 0, "error");
        },
      };
      await nothingStored(async () => writeVersion(refused, deps(), input()));
    });
  });

  it("leaves the data key, and the version if it committed, when the commit outcome is unknown (the connection dropped after COMMIT)", async () => {
    const ctx = await ctxFor(w.alice, "ag-prop");
    const before = await dataKeys();
    const knownIds = new Set((await k.db.pool.query<{ id: string }>("select id from item_versions")).rows.map((r) => r.id));
    const dropped: RequestCtx = {
      ...ctx,
      async commit() {
        await ctx.commit(null); // the server committed
        throw new Error("Connection terminated unexpectedly"); // the client never heard
      },
    };
    await expect(writeVersion(dropped, deps(), input({ title: "Committed anyway" }))).rejects.toBeInstanceOf(WriteUnavailable);
    expect(await dataKeys()).toBe(before + 1);
    const row = (await k.db.pool.query<{ id: string; scope_id: string; writer_handle: string }>("select id, scope_id, writer_handle from item_versions")).rows.find((r) => !knownIds.has(r.id));
    expect(row).toBeDefined();
    const ref = { id: row?.id ?? "", scopeId: row?.scope_id ?? "", status: "private", writerHandle: row?.writer_handle ?? "", targetScopeId: null };
    const opened = await openVersions([permitFor(ref, w.alice)], openContext({ ...deps(), pool: k.db.pool, app: k.db.app }));
    expect(opened.opened.get(ref.id)?.title).toBe("Committed anyway");
  });

  it("ends the request's transaction on every outcome, so no connection is left checked out", async () => {
    await writeVersion(await ctxFor(w.alice, "ag-nowrite"), deps(), input()); // not_found
    await writeVersion(await ctxFor(w.alice, "ag-prop"), deps(), input()); // written
    await expect(writeVersion(faulty(await ctxFor(w.alice, "ag-prop"), /insert into version_events/), deps(), input())).rejects.toBeInstanceOf(WriteUnavailable);
    expect(k.db.app.idleCount).toBe(k.db.app.totalCount);
  });
});
