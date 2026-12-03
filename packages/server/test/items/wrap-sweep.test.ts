// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runtimeConfig } from "../../src/db/roles.js";
import { resolveStatesFrom, sweepStaleWraps } from "../../src/items/wrap-sweep.js";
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
});
