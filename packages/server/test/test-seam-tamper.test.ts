// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import Fastify, { type FastifyInstance } from "fastify";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runtimeConfig } from "../src/db/roles.js";
import { createKeyringOwner, createKeyringStore, type KeyringStore } from "../src/keyring/store.js";
import { registerTamper } from "../src/test-seam/tamper.js";
import { openVersions } from "../src/items/sealing.js";
import { makeWorld, type World } from "./helpers/authz.js";
import { openContext, permitFor, seedVersion, type Seeded } from "./helpers/items.js";
import { startKeyed, type Keyed } from "./helpers/keys.js";

// POST /__test/tamper: 204 only when exactly one row changed and every named field maps to a stored column; otherwise 400 naming the field.
describe("test seam: tamper", () => {
  let k: Keyed;
  let w: World;
  let owner: KeyringStore;
  let appRing: KeyringStore;
  let app: FastifyInstance;

  beforeAll(async () => {
    k = await startKeyed();
    w = await makeWorld(k.db.pool);
    owner = await createKeyringOwner(k.db.cfg);
    appRing = createKeyringStore(runtimeConfig(k.db.cfg));
    app = Fastify();
    registerTamper(app, { pool: k.db.pool, ring: owner });
  });
  afterAll(async () => {
    await app.close();
    await owner.close();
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
  const wrap = async (v: Seeded) => (await appRing.getDataKey(v.dekId, "person")) ?? (await appRing.getDataKey(v.dekId, "shared"));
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

  it("answers 400 naming the constraint when the database itself refuses the change, and changes nothing", async () => {
    const v = await priv();
    const before = await item(v);
    const r = await post({ store: "item", versionId: v.id, set: { status: "pending" } });
    expect(r.code).toBe(400);
    expect(r.body).toMatchObject({ error: "refused_by_database" });
    expect(await item(v)).toEqual(before);
    const k2 = await post({ store: "keyring", versionId: v.id, set: { status: "published" } });
    expect(k2.code).toBe(400);
    expect(k2.body?.error).toBe("refused_by_database");
  });

  it("changes no keyring row unless exactly one wrap matches: two wraps of one data key give 400 and neither changes", async () => {
    const v = await priv();
    const own = await appRing.getDataKey(v.dekId, "person");
    await appRing.insertDataKey({ ...(own as NonNullable<typeof own>), values: { ...(own as NonNullable<typeof own>).values, scopeId: w.scopes.org } }, { person: { handle: w.alice, version: 1 } });
    const r = await post({ store: "keyring", versionId: v.id, set: { layout: 9 } });
    expect(r).toMatchObject({ code: 400, body: { error: "more_than_one_wrap", field: "versionId" } });
    expect(await opens(v)).toBe(true);
  });
});
