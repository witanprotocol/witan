// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { guardedSweep, MAX_ORPHANS, resolveStatesFrom, sweepStaleWraps } from "../../src/items/wrap-sweep.js";
import { createKeyringStore, type KeyringStore } from "../../src/keyring/store.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { seedVersion, type Seeded } from "../helpers/items.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

// The stale-wrap sweep (REQ-CRYPT-032 item 4): a wrap that matches no committed state of its version is removed once the item store shows the outcome,
// and kept while the outcome may be unknown.
describe("the stale-wrap sweep", () => {
  let k: Keyed;
  let w: World;
  let ring: KeyringStore;
  let kr: pg.Pool;

  beforeAll(async () => {
    k = await startKeyed();
    w = await makeWorld(k.db.pool);
    ring = createKeyringStore(runtimeConfig(k.db.cfg));
    kr = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(kr);
  });
  afterAll(async () => {
    await kr.end().catch(() => undefined);
    await ring.close();
    await k.stop();
  });

  const env = () => ({ keys: k.keys, ring, pool: k.db.pool, app: k.db.app, clock: k.clock });
  const pending = () =>
    seedVersion(env(), { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice }).then((v) => v);
  const sweep = () => sweepStaleWraps(ring, resolveStatesFrom({ query: (sql, params) => k.db.app.query(sql, params) }));
  const ids = async (v: Seeded) => (await kr.query<{ wrap_id: string }>("select wrap_id from item_data_keys where dek_id = $1 order by wrap_id", [v.dekId])).rows.map((r) => Number(r.wrap_id));
  const age = (wrapId: number, seconds: number) => kr.query("update item_data_keys set created_at = now() - make_interval(secs => $2) where wrap_id = $1", [wrapId, seconds]);
  /** A second wrap of the version's data key, for a state the row does not hold (bytes are a stand-in: the sweep never opens a wrap). */
  async function addOther(v: Seeded, values: { statusClass: "pending"; targetScopeId: string } | { layout: 1 }): Promise<number> {
    const own = await ring.getDataKey(v.dekId, "person");
    if (!own) throw new Error("no wrap");
    if ("layout" in values) {
      await kr.query("insert into item_data_keys (dek_id, wrap_kind, wrapped, key_ref, aad_layout) values ($1, 'person', $2, 1, 1)", [v.dekId, Buffer.from("old layout")]);
    } else {
      await ring.insertDataKey({ ...own, wrapped: Buffer.from("other state"), values: { ...own.values, statusClass: values.statusClass, targetScopeId: values.targetScopeId } }, { person: { handle: w.alice, version: 1 } });
    }
    return Math.max(...(await ids(v)));
  }

  it("removes the old wrap of a transition that committed and the new wrap of one that rolled back: both match no committed state", async () => {
    const v = await pending();
    const [match] = await ids(v);
    const stale = await addOther(v, { statusClass: "pending", targetScopeId: w.scopes.fin });
    await age(stale, 3600);
    expect(await sweep()).toBe(1);
    expect(await ids(v)).toEqual([match]);
    expect((await ring.getDataKey(v.dekId, "person"))?.wrapId).toBe(match);
  });

  it("keeps a wrap while the outcome may be unknown: it is younger than the grace period", async () => {
    const v = await pending();
    const stale = await addOther(v, { statusClass: "pending", targetScopeId: w.scopes.fin });
    expect(await sweep()).toBe(0);
    expect(await ids(v)).toHaveLength(2);
    await age(stale, 3600);
    expect(await sweep()).toBe(1);
    expect(await ids(v)).toHaveLength(1);
  });

  it("removes a wrap of layout 1 beside the matching layout 2 wrap, and never the matching one", async () => {
    const v = await pending();
    const [match] = await ids(v);
    const old = await addOther(v, { layout: 1 });
    await age(old, 3600);
    await age(match as number, 7200);
    expect(await sweep()).toBe(1);
    expect(await ids(v)).toEqual([match]);
  });

  const erasedRow = (v: Seeded) =>
    k.db.pool.query(
      "update item_versions set status = 'erased', body = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, erased_at = now(), erase_action_id = 'act_x' where dek_id = $1",
      [v.dekId],
    );
  const logged = (v: Seeded) => kr.query("insert into erasure_log (entry, kind, version_id, dek_id, at, action_id) select 1 + count(*), 'version', $1, $2, now(), 'act_x' from erasure_log", [v.id, v.dekId]);

  it("a row that says erased removes nothing: only the erasure log shows that a key was destroyed, and the pass says how many wraps it left", async () => {
    const vs = [await pending(), await pending()];
    for (const v of vs) {
      await erasedRow(v);
      await age((await ids(v))[0] as number, 3600);
    }
    const held: number[] = [];
    expect(await sweepStaleWraps(ring, resolveStatesFrom({ query: (sql, params) => k.db.app.query(sql, params) }), { onErasedHeld: (n) => held.push(n) })).toBe(0);
    for (const v of vs) expect(await ids(v)).toHaveLength(1);
    expect(held).toEqual([2]);
    await kr.query("delete from item_data_keys where dek_id = any ($1)", [vs.map((v) => v.dekId)]);
  });

  it.each(["erased", "gone", "private"] as const)("removes every wrap of a data key that the erasure log names once it is old, and leaves a young one: the item row is %s", async (row) => {
    const v = await pending();
    const [first] = await ids(v); // with a private row this one matches it: the log wins
    const late = await addOther(v, { statusClass: "pending", targetScopeId: w.scopes.fin });
    if (row === "erased") await erasedRow(v);
    if (row === "gone") await k.db.pool.query("delete from item_versions where dek_id = $1", [v.dekId]);
    await logged(v);
    await age(first as number, 3600);
    expect(await sweep()).toBe(1);
    expect(await ids(v)).toEqual([late]);
    await age(late, 3600);
    expect(await sweep()).toBe(1);
    expect(await ids(v)).toEqual([]);
  });

  it("removes the wraps of a data key that no item row holds (a write that rolled back), but only once they are old", async () => {
    const own = await ring.getDataKey((await pending()).dekId, "person");
    const orphan = "dk_orphan_" + Math.random().toString(36).slice(2);
    await ring.insertDataKey({ ...(own as NonNullable<typeof own>), dekId: orphan }, { person: { handle: w.alice, version: 1 } });
    const count = async () => Number((await kr.query<{ n: string }>("select count(*) as n from item_data_keys where dek_id = $1", [orphan])).rows[0]?.n);
    expect(await sweep()).toBe(0);
    expect(await count()).toBe(1);
    await kr.query("update item_data_keys set created_at = now() - interval '1 hour' where dek_id = $1", [orphan]);
    expect(await sweep()).toBe(1);
    expect(await count()).toBe(0);
  });

  it("leaves a data key alone when none of its wraps matches the row: that is for an operator, and only a matching wrap proves the other is stale", async () => {
    const v = await pending();
    await kr.query("update item_data_keys set scope_id = 'sc_elsewhere', created_at = now() - interval '1 hour' where dek_id = $1", [v.dekId]);
    const extra = await addOther(v, { statusClass: "pending", targetScopeId: w.scopes.fin });
    await age(extra, 3600);
    expect(await sweep()).toBe(0);
    expect(await ids(v)).toHaveLength(2);
  });

  it("removes nothing when the item store cannot be read: an unknown outcome keeps the wrap", async () => {
    const v = await pending();
    const stale = await addOther(v, { statusClass: "pending", targetScopeId: w.scopes.fin });
    await age(stale, 3600);
    await expect(sweepStaleWraps(ring, async () => Promise.reject(new Error("item store down")))).rejects.toThrow(/item store down/);
    expect(await ids(v)).toHaveLength(2);
    expect(await sweep()).toBe(1);
  });

  it("works through batches", async () => {
    const vs = [];
    for (let i = 0; i < 3; i++) vs.push(await pending());
    for (const v of vs) await age(await addOther(v, { statusClass: "pending", targetScopeId: w.scopes.fin }), 3600);
    expect(await sweep()).toBe(3);
  });

  it("witan_dek_states answers the app role with the bound columns only, for the IDs it is given, and no other role may call it", async () => {
    const v = await pending();
    const rows = (await k.db.app.query("select * from witan_dek_states($1::text[])", [[v.dekId, "dk_none"]])).rows;
    expect(rows).toEqual([{ dek_id: v.dekId, version_id: v.id, scope_id: w.scopes.priv.alice, scope_kind: "private", status: "private", writer_handle: w.alice, target_scope_id: null }]);
    const acl = await k.db.pool.query<{ app: boolean; indexer: boolean; public: boolean }>(
      `select has_function_privilege('witan_app', 'witan_dek_states(text[])', 'execute') as app,
              has_function_privilege('witan_indexer', 'witan_dek_states(text[])', 'execute') as indexer,
              (select exists (select 1 from pg_proc p, aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a where p.proname = 'witan_dek_states' and a.grantee = 0)) as public`,
    );
    expect(acl.rows[0]).toEqual({ app: true, indexer: false, public: false });
  });

  describe("the guards (Cass B-9b-1)", () => {
    const appDb = () => ({ query: (sql: string, params: unknown[]) => k.db.app.query(sql, params) });
    // Earlier tests leave aged wraps behind; these tests count what a pass removes.
    beforeEach(async () => {
      await kr.query("delete from item_data_keys where created_at < now() - interval '10 minutes'");
    });
    const orgOf = async () => (await k.db.pool.query<{ org_id: string }>("select org_id from org")).rows[0]?.org_id as string;
    /** `n` data keys that no item row holds, all old. */
    async function orphans(n: number): Promise<string[]> {
      const own = await ring.getDataKey((await pending()).dekId, "person");
      const ids = Array.from({ length: n }, (_, i) => `dk_orphan_${Math.random().toString(36).slice(2)}_${i}`);
      for (const dekId of ids) await ring.insertDataKey({ ...(own as NonNullable<typeof own>), dekId }, { person: { handle: w.alice, version: 1 } });
      await kr.query("update item_data_keys set created_at = now() - interval '1 hour' where dek_id like 'dk_orphan_%'");
      return ids;
    }
    const left = async (ids: string[]) => Number((await kr.query<{ n: string }>("select count(*) as n from item_data_keys where dek_id = any ($1::text[])", [ids])).rows[0]?.n);
    const run = (over: { serving?: boolean; org?: string | null } = {}, log: string[] = []) =>
      guardedSweep({
        ring,
        db: over.org === null ? { query: (sql, params) => (sql.includes("from org") ? Promise.resolve({ rows: [] }) : k.db.app.query(sql, params)) } : appDb(),
        keys: { serving: () => over.serving ?? true, currentOrgId: over.org ?? "" },
        writesPaused: async () => false,
        log: (m) => log.push(m),
      });

    it("(a) an item store with no organisation row: nothing is removed, and the skip is logged", async () => {
      const ids = await orphans(3);
      const log: string[] = [];
      expect(await run({ org: null }, log)).toBe(0);
      expect(await left(ids)).toBe(3);
      expect(log.join("\n")).toMatch(/skipped .*item store is not the organisation/);
    });

    it("(a) an item store of another organisation, or a key service that is not serving: nothing is removed, the skip is logged", async () => {
      const ids = await orphans(3);
      const log: string[] = [];
      expect(await run({ org: "someone-else" }, log)).toBe(0);
      expect(await run({ serving: false, org: await orgOf() }, log)).toBe(0);
      expect(await left(ids)).toBe(3);
      expect(log).toHaveLength(2);
      expect(log[1]).toMatch(/not serving/);
    });

    it("the verified item store is swept, and a pass that removes nothing says nothing", async () => {
      const ids = await orphans(2);
      const log: string[] = [];
      expect(await run({ org: await orgOf() }, log)).toBe(2);
      expect(await left(ids)).toBe(0);
      expect(log).toEqual(["keyring: removed 2 stale data key wraps"]);
      log.length = 0;
      expect(await run({ org: await orgOf() }, log)).toBe(0);
      expect(log).toEqual([]);
    });

    it("(b) more orphans than the cap: none of them is removed, an alert with the count is logged, and the matched-state removal still happens", async () => {
      const orphaned = await orphans(MAX_ORPHANS + 1);
      const v = await pending();
      const stale = await addOther(v, { statusClass: "pending", targetScopeId: w.scopes.fin });
      await age(stale, 3600);
      const log: string[] = [];
      expect(await run({ org: await orgOf() }, log)).toBe(1);
      expect(await left(orphaned)).toBe(MAX_ORPHANS + 1);
      expect(await ids(v)).toHaveLength(1);
      expect(log.join("\n")).toContain(`ALERT the stale wrap sweep found ${MAX_ORPHANS + 1} data key wraps`);
      expect(log.join("\n")).not.toContain("dk_orphan");
    });

    it("exactly the cap is removed", async () => {
      const ids = await orphans(MAX_ORPHANS);
      expect(await run({ org: await orgOf() })).toBe(MAX_ORPHANS);
      expect(await left(ids)).toBe(0);
    });

    it("never throws: a failing item store is a logged retry", async () => {
      const log: string[] = [];
      const r = await guardedSweep({ ring, db: { query: () => Promise.reject(new Error("down")) }, keys: { serving: () => true, currentOrgId: "x" }, writesPaused: async () => false, log: (m) => log.push(m) });
      expect(r).toBe(0);
      expect(log.join("\n")).toMatch(/skipped|failed; will retry/);
    });
  });
});
