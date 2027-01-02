// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { surviveLostConnections } from "../src/db/lost-connection.js";
import { settleAllAlerts, writeAlertNow } from "../src/alerts/raise.js";
import { keyForm } from "../src/accounts/name.js";
import Fastify, { type FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runtimeConfig } from "../src/db/roles.js";
import { createKeyringStore, type KeyringStore } from "../src/keyring/store.js";
import { registerTamper } from "../src/test-seam/tamper.js";
import { credentialMac } from "../src/accounts/credential-mac.js";
import { randomBytes } from "node:crypto";
import { openGroupNames, openVersions } from "../src/items/sealing.js";
import { createGroupRow } from "../src/items/store.js";
import { makeWorld, type World } from "./helpers/authz.js";
import { openContext, permitFor, seedVersion, type Seeded } from "./helpers/items.js";
import { startKeyed, type Keyed } from "./helpers/keys.js";

// POST /__test/tamper: 204 only when exactly one row changed and every named field maps to a stored column; otherwise 400 naming the field.
describe("test seam: tamper", () => {
  let k: Keyed;
  let w: World;
  /** The seam's own owner connection to the keyring database. */
  let kr: pg.Pool;
  let appRing: KeyringStore;
  let app: FastifyInstance;

  beforeAll(async () => {
    k = await startKeyed();
    w = await makeWorld(k.db.pool);
    kr = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(kr);
    appRing = createKeyringStore(runtimeConfig(k.db.cfg));
    app = Fastify();
    registerTamper(app, { pool: k.db.pool, keyring: kr, serving: k.db.app, credentialMac: (id) => credentialMac(k.keys, id) });
  });
  afterAll(async () => {
    await app.close();
    await kr.end().catch(() => undefined);
    await appRing.close();
    await k.stop();
  });

  const env = () => ({ keys: k.keys, ring: appRing, pool: k.db.pool, app: k.db.app, clock: k.clock });
  const priv = () => seedVersion(env(), { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice });
  const pending = () =>
    seedVersion(env(), { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "pending", writer: w.alice, targetScopeId: w.scopes.fin, targetScopeKind: "group" });
  const post = async (payload: unknown) => {
    const r = await app.inject({ method: "POST", url: "/__test/tamper", payload: payload as object });
    return { code: r.statusCode, body: r.body === "" ? null : (r.json() as { error: string; field: string }) };
  };
  const item = async (v: Seeded) => (await k.db.pool.query("select scope_id, scope_kind, status, writer_handle, target_scope_id, target_scope_kind from item_versions where id = $1", [v.id])).rows[0];
  const wrap = async (v: Seeded) => {
    const w1 = (await appRing.getDataKey(v.dekId, "person")) ?? (await appRing.getDataKey(v.dekId, "shared"));
    // The age moves with the clock; every other field is what a tamper may change.
    return w1 === null ? null : { ...w1, ageSeconds: 0 };
  };
  /** Opens with a permit for the row as it stands. */
  const opens = async (v: Seeded) => {
    const row = await item(v);
    return (await openVersions([permitFor({ ...v.ref, scopeId: row.scope_id, status: row.status, writerHandle: row.writer_handle }, w.alice)], openContext(env()))).opened.size === 1;
  };

  it("sets item columns, the kind next to a scope included, and the version stops opening", async () => {
    const v = await priv();
    expect((await post({ store: "item", versionId: v.id, set: { scopeId: w.scopes.org, writerHandle: w.bob } })).code).toBe(204);
    expect(await item(v)).toMatchObject({ scope_id: w.scopes.org, scope_kind: "org", writer_handle: w.bob });
    expect(await opens(v)).toBe(false);
    expect((await post({ store: "item", versionId: v.id, set: { scopeId: w.scopes.priv.alice, writerHandle: w.alice } })).code).toBe(204);
    expect(await opens(v)).toBe(true);
  });

  it("sets the target of a pending version and clears it again with status", async () => {
    const v = await pending();
    expect((await post({ store: "item", versionId: v.id, set: { targetScopeId: w.scopes.org } })).code).toBe(204);
    expect(await item(v)).toMatchObject({ target_scope_id: w.scopes.org, target_scope_kind: "org" });
    expect((await post({ store: "item", versionId: v.id, set: { status: "private", targetScopeId: null } })).code).toBe(204);
    expect(await item(v)).toMatchObject({ status: "private", target_scope_id: null, target_scope_kind: null });
  });

  describe("slice 3 stores (plan Task 23)", () => {
    it("group: one byte of the sealed name flipped, so the name no longer opens; an unknown or malformed group is 400", async () => {
      const g = await createGroupRow(k.db.pool, k.keys, `Tamper ${randomUUID().slice(0, 6)}`);
      expect((await openGroupNames(k.keys, k.db.app, [g])).get(g)).toBeDefined();
      expect((await post({ store: "group", groupId: g })).code).toBe(204);
      expect((await openGroupNames(k.keys, k.db.app, [g])).get(g)).toBeUndefined();
      await settleAllAlerts();
      for (const groupId of [randomUUID(), "not-a-uuid", 7]) expect((await post({ store: "group", groupId })).body).toEqual({ error: "bad_request", field: "groupId" });
      await k.db.pool.query("delete from groups where id = $1", [g]);
    });

    it("lookup: the entry that leads to one handle leads to another; no entry, the same handle or a missing one is 400", async () => {
      const from = `p_${randomUUID().slice(0, 12)}`;
      const to = `p_${randomUUID().slice(0, 12)}`;
      await appRing.insertLookupEntry(k.keys.builtinNameMac(keyForm(`zed ${from}`)), from);
      expect((await post({ store: "lookup", handle: from, toHandle: to })).code).toBe(204);
      expect((await kr.query("select person_handle from builtin_lookup where person_handle = any($1::text[])", [[from, to]])).rows).toEqual([{ person_handle: to }]);
      expect((await post({ store: "lookup", handle: from, toHandle: to })).body).toEqual({ error: "no_entry", field: "handle" });
      expect((await post({ store: "lookup", handle: to, toHandle: to })).body).toEqual({ error: "bad_request", field: "toHandle" });
      expect((await post({ store: "lookup", toHandle: to })).body).toEqual({ error: "bad_request", field: "handle" });
      await kr.query("delete from builtin_lookup where person_handle = $1", [to]);
    });

    it("alert: an update and a delete as the serving role are refused by the database, and the row stays as it was", async () => {
      await writeAlertNow(k.db.pool, { kind: "group_name", subject: { type: "group", id: null } }, k.clock.now());
      const row = async () => (await k.db.pool.query("select * from integrity_alerts where kind = 'group_name' order by id desc limit 1")).rows[0] as { id: string };
      const before = await row();
      const alertId = Number(before.id);
      for (const op of ["update", "delete"]) expect((await post({ store: "alert", alertId, op })).body, op).toEqual({ error: "refused_by_database", field: "op" });
      expect(await row()).toEqual(before);
      expect((await post({ store: "alert", alertId, op: "insert" })).body).toEqual({ error: "bad_request", field: "op" });
      expect((await post({ store: "alert", alertId: "1", op: "update" })).body).toEqual({ error: "bad_request", field: "alertId" });
    });
  });

  it("sets keyring wrap values: status class, target, layout, scope, writer and kind", async () => {
    const v = await pending();
    expect((await post({ store: "keyring", versionId: v.id, set: { status: "private", targetScopeId: null } })).code).toBe(204);
    expect(await wrap(v)).toMatchObject({ values: { statusClass: "private", targetScopeId: null } });
    expect(await opens(v)).toBe(false);
    expect((await post({ store: "keyring", versionId: v.id, set: { status: "pending", targetScopeId: w.scopes.fin, layout: 1 } })).code).toBe(204);
    expect(await wrap(v)).toMatchObject({ aadLayout: 1 });
    expect((await post({ store: "keyring", versionId: v.id, set: { layout: 2, scopeId: w.scopes.priv.alice, writerHandle: w.alice, wrapKind: "person" } })).code).toBe(204);
    expect(await opens(v)).toBe(true);
  });

  it("swaps bodies and data key IDs of two versions, and swapping back restores both", async () => {
    const [a, b] = [await priv(), await priv()];
    for (const part of ["body", "dek"] as const) {
      const first = await post({ store: "item", swap: part, versionId: a.id, withVersionId: b.id });
      expect(first.code, part).toBe(204);
      expect(await opens(a)).toBe(false);
      expect((await post({ store: "item", swap: part, versionId: a.id, withVersionId: b.id })).code).toBe(204);
      expect(await opens(a)).toBe(true);
    }
  });

  it("answers 400 naming the field, and changes nothing, for an unknown or mistyped field", async () => {
    const v = await priv();
    const before = await item(v);
    const bad: Array<[unknown, string]> = [
      [{ store: "item", versionId: v.id, set: { scope: "x" } }, "scope"],
      [{ store: "item", versionId: v.id, set: { scopeId: w.scopes.org, layout: 2 } }, "layout"],
      [{ store: "item", versionId: v.id, set: { status: 3 } }, "status"],
      [{ store: "item", versionId: v.id, set: { scopeId: "sc_00000000000000000000000000" } }, "scopeId"],
      [{ store: "item", versionId: v.id, set: {} }, "set"],
      [{ store: "item", versionId: v.id }, "set"],
      [{ store: "keyring", versionId: v.id, set: { targetScopeId: w.scopes.fin, scope: "x" } }, "scope"],
      [{ store: "keyring", versionId: v.id, set: { wrapKind: "both" } }, "wrapKind"],
      [{ store: "keyring", versionId: v.id, set: { layout: "2" } }, "layout"],
      [{ store: "keyring", versionId: "iv_nope", set: { layout: 2 } }, "versionId"],
      [{ store: "item", versionId: "iv_nope", set: { status: "private" } }, "versionId"],
      [{ store: "item", swap: "body", versionId: v.id, withVersionId: "iv_nope" }, "withVersionId"],
      [{ store: "item", swap: "body", versionId: v.id, withVersionId: v.id }, "withVersionId"],
      [{ store: "item", swap: "key", versionId: v.id, withVersionId: v.id }, "swap"],
      [{ store: "other", versionId: v.id, set: {} }, "store"],
      [{ store: "item" }, "versionId"],
    ];
    for (const [payload, field] of bad) {
      const r = await post(payload);
      expect(r.code, JSON.stringify(payload)).toBe(400);
      expect(r.body?.field, JSON.stringify(payload)).toBe(field);
    }
    expect(await item(v)).toEqual(before);
    expect(await opens(v)).toBe(true);
  });

  it("answers 400 naming the constraint when the database refuses a single-column domain, and changes nothing", async () => {
    const v = await priv();
    const before = await item(v);
    const r = await post({ store: "item", versionId: v.id, set: { status: "publishd" } });
    expect(r.code).toBe(400);
    expect(r.body).toMatchObject({ error: "refused_by_database" });
    expect(await item(v)).toEqual(before);
    const k2 = await post({ store: "keyring", versionId: v.id, set: { status: "published" } });
    expect(k2.code).toBe(400);
    expect(k2.body?.error).toBe("refused_by_database");
  });

  it("(I-9b-2) answers 400 `unchanged`, and changes nothing, when the new values are the ones the row already holds", async () => {
    const v = await priv();
    const before = await item(v);
    expect(await post({ store: "item", versionId: v.id, set: { scopeId: w.scopes.priv.alice } })).toMatchObject({ code: 400, body: { error: "unchanged", field: "scopeId" } });
    expect(await post({ store: "item", versionId: v.id, set: { status: "private", writerHandle: w.alice, targetScopeId: null } })).toMatchObject({ code: 400, body: { error: "unchanged", field: "status" } });
    expect(await item(v)).toEqual(before);
    const own = await wrap(v);
    expect(await post({ store: "keyring", versionId: v.id, set: { writerHandle: w.alice } })).toMatchObject({ code: 400, body: { error: "unchanged", field: "writerHandle" } });
    expect(await post({ store: "keyring", versionId: v.id, set: { wrapKind: "person", layout: 2, status: "private", targetScopeId: null } })).toMatchObject({ code: 400, body: { error: "unchanged" } });
    expect(await wrap(v)).toEqual(own);
    // One value that differs is enough.
    expect((await post({ store: "item", versionId: v.id, set: { scopeId: w.scopes.priv.alice, writerHandle: w.bob } })).code).toBe(204);
    expect((await post({ store: "item", versionId: v.id, set: { writerHandle: w.alice } })).code).toBe(204);
  });

  describe("(f) the item tamper is not bound by the table's cross-column checks (Cass ruling), and they are back afterwards", () => {
    const checks = async () => (await k.db.pool.query<{ conname: string; convalidated: boolean }>("select conname, convalidated from pg_constraint where conrelid = 'item_versions'::regclass and contype = 'c' and cardinality(conkey) > 1 order by conname")).rows;

    it("PA to published in its private scope, PA to the finance scope published, and a pending version moved to a group scope all give 204 and can be restored", async () => {
      const before = await checks();
      expect(before.length).toBeGreaterThan(0);
      const pa = await priv();
      const pf = await pending();
      const run = async (v: Seeded, set: object, restore: object) => {
        expect((await post({ store: "item", versionId: v.id, set })).code, JSON.stringify(set)).toBe(204);
        expect((await post({ store: "item", versionId: v.id, set: restore })).code, JSON.stringify(restore)).toBe(204);
      };
      await run(pa, { status: "published" }, { status: "private" });
      await run(pa, { scopeId: w.scopes.fin, status: "published" }, { scopeId: w.scopes.priv.alice, status: "private" });
      await run(pf, { scopeId: w.scopes.fin }, { scopeId: w.scopes.priv.alice });
      await run(pa, { status: "pending" }, { status: "private" });
      expect(await opens(pa)).toBe(true);
      expect(await opens(pf)).toBe(true);
      // The checks exist again, under their own names, and are enforced for every later write.
      const after = await checks();
      expect(after.map((c) => c.conname)).toEqual(before.map((c) => c.conname));
      expect(after.every((c) => c.convalidated === false || before.find((b) => b.conname === c.conname)?.convalidated)).toBe(true);
      const bad = [
        "update item_versions set status = 'published' where id = $1",
        "update item_versions set status = 'pending' where id = $1",
        "update item_versions set scope_id = $2, scope_kind = 'group' where id = $1 and status = 'pending'",
      ];
      for (const sql of bad.slice(0, 2)) await expect(k.db.pool.query(sql, [pa.id]), sql).rejects.toThrow(/violates check constraint/);
      await expect(k.db.pool.query(bad[2] as string, [pf.id, w.scopes.fin])).rejects.toThrow(/violates check constraint/);
    });

    it("the states (f) and (g) reach the server's integrity check: a permit for the row as it stands does not open it, and the reason is bad_state; the base action's is missing_data_key", async () => {
      const kinds = async (v: Seeded) => (await settleAllAlerts(), await k.db.pool.query<{ kind: string }>("select kind from integrity_alerts where operator_ref = $1 order by kind", [v.dekId])).rows.map((r) => r.kind);
      const pa = await priv();
      const pf = await pending();
      const base = await priv();
      expect((await post({ store: "item", versionId: pa.id, set: { status: "published" } })).code).toBe(204); // (f)
      expect((await post({ store: "item", versionId: pf.id, set: { scopeId: w.scopes.fin } })).code).toBe(204); // (g)
      expect((await post({ store: "item", versionId: base.id, set: { scopeId: w.scopes.fin, status: "published" } })).code).toBe(204);
      expect(await opens(pa)).toBe(false);
      expect(await opens(pf)).toBe(false);
      expect(await opens(base)).toBe(false);
      expect(await kinds(pa)).toEqual(["status_scope"]);
      expect(await kinds(pf)).toEqual(["status_scope"]);
      expect(await kinds(base)).toEqual(["item_missing_data_key"]);
    });

    it("a refused tamper puts the checks back too: a typo leaves them in place and unchanged", async () => {
      const before = await checks();
      const v = await priv();
      expect((await post({ store: "item", versionId: v.id, set: { status: "publishd" } })).code).toBe(400);
      expect(await checks()).toEqual(before);
    });

    it("a second tamper works while the checks are NOT VALID, and the table is not left locked or half changed", async () => {
      const v = await priv();
      expect((await post({ store: "item", versionId: v.id, set: { status: "published" } })).code).toBe(204);
      expect((await post({ store: "item", versionId: v.id, set: { status: "withheld" } })).code).toBe(204);
      expect((await post({ store: "item", versionId: v.id, set: { status: "private" } })).code).toBe(204);
      expect((await k.db.pool.query("select count(*)::int as n from pg_constraint where conrelid = 'item_versions'::regclass and contype = 'c' and cardinality(conkey) > 1")).rows[0].n).toBe((await checks()).length);
    });
  });

  it("changes no keyring row unless exactly one wrap matches: two wraps of one data key give 400 and neither changes", async () => {
    const v = await priv();
    const own = await appRing.getDataKey(v.dekId, "person");
    await appRing.insertDataKey({ ...(own as NonNullable<typeof own>), values: { ...(own as NonNullable<typeof own>).values, scopeId: w.scopes.org } }, { person: { handle: w.alice, version: 1 } });
    const r = await post({ store: "keyring", versionId: v.id, set: { layout: 9 } });
    expect(r).toMatchObject({ code: 400, body: { error: "more_than_one_wrap", field: "versionId" } });
    expect(await opens(v)).toBe(true);
  });

  describe("slice 2d: a credential's lookup entry (Cass I8)", () => {
    const lookup = async () => (await kr.query<{ mac: Buffer; person_handle: string }>("select mac, person_handle from builtin_lookup order by mac")).rows.map((r) => `${r.mac.toString("hex")}:${r.person_handle}`);
    const credId = () => randomBytes(16).toString("base64url");
    const macHex = (id: string) => credentialMac(k.keys, id).toString("hex");

    it("add creates the entry of a credential ID the harness sends, point moves it, delete removes it; each changes only that keyring row", async () => {
      const id = credId();
      const before = await lookup();
      expect((await post({ store: "credential_entry", credentialId: id, add: w.alice })).code).toBe(204);
      expect(await lookup()).toEqual([...before, `${macHex(id)}:${w.alice}`].sort());
      expect((await post({ store: "credential_entry", credentialId: id, point: w.bob })).code).toBe(204);
      expect(await lookup()).toEqual([...before, `${macHex(id)}:${w.bob}`].sort());
      expect((await post({ store: "credential_entry", credentialId: id, delete: true })).code).toBe(204);
      expect(await lookup()).toEqual(before);
    });

    it("answers 400 naming the field, and changes nothing, for a bad ID, an unknown handle, no entry, an existing entry, no change, or two kinds at once", async () => {
      const id = credId();
      expect((await post({ store: "credential_entry", credentialId: id, add: w.alice })).code).toBe(204);
      const before = await lookup();
      const cases: Array<[unknown, { error: string; field: string }]> = [
        [{ store: "credential_entry", credentialId: `${id}=`, point: w.bob }, { error: "bad_request", field: "credentialId" }],
        [{ store: "credential_entry", credentialId: 7, point: w.bob }, { error: "bad_request", field: "credentialId" }],
        [{ store: "credential_entry", credentialId: id, point: "nobody" }, { error: "bad_request", field: "point" }],
        [{ store: "credential_entry", credentialId: credId(), point: w.bob }, { error: "no_entry", field: "credentialId" }],
        [{ store: "credential_entry", credentialId: credId(), delete: true }, { error: "no_entry", field: "credentialId" }],
        [{ store: "credential_entry", credentialId: id, add: w.bob }, { error: "refused_by_database", field: "builtin_lookup_pkey" }],
        [{ store: "credential_entry", credentialId: id, point: w.alice }, { error: "unchanged", field: "point" }],
        [{ store: "credential_entry", credentialId: id, point: w.bob, delete: true }, { error: "bad_request", field: "kind" }],
        [{ store: "credential_entry", credentialId: id }, { error: "bad_request", field: "kind" }],
        [{ store: "credential_entry", credentialId: id, point: w.bob, versionId: "x" }, { error: "bad_request", field: "body" }],
        [{ store: "credential_entry", credentialId: id, delete: "yes" }, { error: "bad_request", field: "delete" }],
      ];
      for (const [payload, body] of cases) {
        const r = await post(payload);
        expect(r.code, JSON.stringify(payload)).toBe(400);
        expect(r.body, JSON.stringify(payload)).toMatchObject(body);
      }
      expect(await lookup()).toEqual(before);
    });
  });
});
