// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Permit } from "../../src/authz/permit.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { openVersions } from "../../src/items/sealing.js";
import { wrapSpecOf } from "../../src/items/wrap-spec.js";
import { createKeyringStore, type KeyringStore } from "../../src/keyring/store.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { openContext, permitFor, seedVersion, type Seeded } from "../helpers/items.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

// AAD layout 2 of wrapped item data keys (REQ-CRYPT-022, 032, 122, 127; TC-CRYPT-006): person wraps bind the writer, scope, status class and target
// scope; shared wraps bind the scope; the wrapping kind comes from the status and the scope type; layout 1 is gone.
describe("wrap layout 2 and the wrapping kind", () => {
  it("chooses the wrapping from the status and the type of the scope, and refuses every other combination", () => {
    const st = (status: string, scopeKind: string, targetScopeId: string | null = null) => ({ status, scopeKind, scopeId: "sc", writerHandle: "ph", targetScopeId });
    expect(wrapSpecOf(st("private", "private"))).toEqual({ kind: "person", values: { writerHandle: "ph", scopeId: "sc", statusClass: "private", targetScopeId: null } });
    // A superseded private draft keeps status class `private` (REQ-CRYPT-022).
    expect(wrapSpecOf(st("superseded", "private"))?.values.statusClass).toBe("private");
    expect(wrapSpecOf(st("pending", "private", "sc_t"))).toEqual({ kind: "person", values: { writerHandle: "ph", scopeId: "sc", statusClass: "pending", targetScopeId: "sc_t" } });
    // A private row never binds a target it happens to carry; a pending one must have it.
    expect(wrapSpecOf(st("private", "private", "sc_t"))?.values.targetScopeId).toBeNull();
    for (const kind of ["group", "org"]) {
      for (const status of ["published", "superseded", "withheld"]) {
        expect(wrapSpecOf(st(status, kind)), `${status} in ${kind}`).toEqual({ kind: "shared", values: { writerHandle: null, scopeId: "sc", statusClass: null, targetScopeId: null } });
      }
    }
    const refused: Array<[string, string, (string | null)?]> = [
      ["published", "private"], ["withheld", "private"], ["pending", "private"], ["pending", "group", "sc_t"], ["pending", "org", "sc_t"], ["private", "group"],
      ["private", "org"], ["erased", "private"], ["erased", "group"], ["published", "weird"], ["weird", "private"],
    ];
    for (const [status, kind, target] of refused) expect(wrapSpecOf(st(status, kind, target ?? null)), `${status} in ${kind}`).toBeNull();
  });
});

describe("wrap layout 2 against a keyring", () => {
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
  const priv = () => seedVersion(env(), { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice });
  const pending = (target = w.scopes.fin) =>
    seedVersion(env(), { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "pending", writer: w.alice, targetScopeId: target, targetScopeKind: "group" });
  const published = () => seedVersion(env(), { orgId: w.orgId, scopeId: w.scopes.fin, scopeKind: "group", status: "published", writer: w.carol, versionNumber: 1 });

  /** Opens the version with a permit for the row as it stands, and returns what became of it: `ok`, or the reason of the integrity alert. */
  async function outcome(v: Seeded, patch: Partial<Permit> = {}): Promise<string> {
    const row = (await k.db.pool.query<{ scope_id: string; status: string; writer_handle: string }>("select scope_id, status, writer_handle from item_versions where id = $1", [v.id])).rows[0];
    const permit = permitFor({ ...v.ref, scopeId: row?.scope_id ?? "", status: row?.status as never, writerHandle: row?.writer_handle ?? "" }, w.alice);
    const r = await openVersions([{ ...permit, ...patch } as Permit], openContext(env()));
    if (r.opened.size === 1) return "ok";
    return (await settleAllAlerts(), await k.db.pool.query<{ kind: string }>("select kind from integrity_alerts where operator_ref = $1", [v.dekId])).rows[0]?.kind.replace(/^item_/, "") ?? "no alert";
  }
  const wraps = (v: Seeded) => kr.query("select writer_handle, scope_id, status_class, target_scope_id, aad_layout, wrap_kind from item_data_keys where dek_id = $1 order by wrap_id", [v.dekId]);

  it("stores the values each wrap binds, next to its bytes, on layout 2", async () => {
    expect((await wraps(await priv())).rows).toEqual([{ writer_handle: w.alice, scope_id: w.scopes.priv.alice, status_class: "private", target_scope_id: null, aad_layout: 2, wrap_kind: "person" }]);
    expect((await wraps(await pending())).rows).toEqual([{ writer_handle: w.alice, scope_id: w.scopes.priv.alice, status_class: "pending", target_scope_id: w.scopes.fin, aad_layout: 2, wrap_kind: "person" }]);
    expect((await wraps(await published())).rows).toEqual([{ writer_handle: null, scope_id: w.scopes.fin, status_class: null, target_scope_id: null, aad_layout: 2, wrap_kind: "shared" }]);
  });

  it("opens all three, a pending version being born with its target", async () => {
    for (const v of [await priv(), await pending(), await published()]) expect(await outcome(v)).toBe("ok");
  });

  describe("a database writer who changes the item row (CA4)", () => {
    it("the target scope of a pending version: no wrap matches the row, so the data key is missing; with the keyring changed to match, the AEAD fails", async () => {
      const a = await pending();
      await k.db.pool.query("update item_versions set target_scope_id = $2, target_scope_kind = 'org' where id = $1", [a.id, w.scopes.org]);
      expect(await outcome(a)).toBe("missing_data_key");
      const b = await pending();
      await k.db.pool.query("update item_versions set target_scope_id = $2, target_scope_kind = 'org' where id = $1", [b.id, w.scopes.org]);
      await kr.query("update item_data_keys set target_scope_id = $2 where dek_id = $1", [b.dekId, w.scopes.org]);
      expect(await outcome(b)).toBe("auth_failed");
    });

    it("pending to private (the steward-read attack of OI-21): missing key, and an AEAD failure with the keyring changed to match", async () => {
      const a = await pending();
      await k.db.pool.query("update item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = $1", [a.id]);
      expect(await outcome(a)).toBe("missing_data_key");
      const b = await pending();
      await k.db.pool.query("update item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = $1", [b.id]);
      await kr.query("update item_data_keys set status_class = 'private', target_scope_id = null where dek_id = $1", [b.dekId]);
      expect(await outcome(b)).toBe("auth_failed");
    });

    it("private to pending: the same", async () => {
      const a = await priv();
      await k.db.pool.query("update item_versions set status = 'pending', target_scope_id = $2, target_scope_kind = 'group' where id = $1", [a.id, w.scopes.fin]);
      expect(await outcome(a)).toBe("missing_data_key");
      const b = await priv();
      await k.db.pool.query("update item_versions set status = 'pending', target_scope_id = $2, target_scope_kind = 'group' where id = $1", [b.id, w.scopes.fin]);
      await kr.query("update item_data_keys set status_class = 'pending', target_scope_id = $2 where dek_id = $1", [b.dekId, w.scopes.fin]);
      expect(await outcome(b)).toBe("auth_failed");
    });
  });

  describe("a database writer who changes the keyring", () => {
    it("a value in the stored wrap: it selects no wrap (REQ-CRYPT-122), so the data key is missing", async () => {
      for (const set of ["writer_handle = 'ph_other'", "scope_id = 'sc_other'", "status_class = 'pending', target_scope_id = 'sc_t'"]) {
        const v = await priv();
        await kr.query(`update item_data_keys set ${set} where dek_id = $1`, [v.dekId]);
        expect(await outcome(v), set).toBe("missing_data_key");
      }
    });

    it("a stored layout outside the accepted set, even with matching values, is an unknown format; layout 1 of an earlier draft is never accepted", async () => {
      const a = await priv();
      await kr.query("update item_data_keys set aad_layout = 9 where dek_id = $1", [a.dekId]);
      expect(await outcome(a)).toBe("unknown_layout");
      const b = await priv();
      await kr.query("update item_data_keys set aad_layout = 1 where dek_id = $1", [b.dekId]);
      expect(await outcome(b)).toBe("unknown_layout");
      // A layout 1 row as an earlier draft wrote it carries no values: nothing selects it.
      const c = await priv();
      await kr.query("update item_data_keys set aad_layout = 1, writer_handle = null, scope_id = null, status_class = null, target_scope_id = null where dek_id = $1", [c.dekId]);
      expect(await outcome(c)).toBe("missing_data_key");
    });
  });

  describe("two wraps of one data key coexist while a transition is under way (REQ-CRYPT-032 item 3, 122)", () => {
    it("a read uses the wrap whose values equal the row's, and the other changes nothing", async () => {
      const v = await pending();
      const own = await ring.getDataKey(v.dekId, "person");
      expect(own).not.toBeNull();
      // The wrap of the state the transition is moving to (a stand-in for the bytes: this tests selection, not the new AEAD).
      await ring.insertDataKey({ ...(own as NonNullable<typeof own>), values: { ...(own as NonNullable<typeof own>).values, statusClass: "private", targetScopeId: null }, wrapped: Buffer.from("not a real wrap") }, { person: { handle: w.alice, version: 1 } });
      expect((await wraps(v)).rowCount).toBe(2);
      expect(await outcome(v)).toBe("ok"); // the row is still pending: the first wrap is selected
      expect((await ring.getDataKey(v.dekId, "person", { writerHandle: w.alice, scopeId: w.scopes.priv.alice, statusClass: "private", targetScopeId: null }))?.wrapped.toString()).toBe("not a real wrap");
      // The same wrap twice is refused.
      await expect(ring.insertDataKey({ ...(own as NonNullable<typeof own>) }, { person: { handle: w.alice, version: 1 } })).rejects.toThrow(/item_data_keys_wrap|duplicate/);
      // The transition commits in the item store: now the row selects the other wrap.
      await k.db.pool.query("update item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = $1", [v.id]);
      expect(await outcome(v)).toBe("unknown_format"); // the stand-in bytes are not a sealed value
    });
  });
});
