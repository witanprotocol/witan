// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Permit } from "../../src/authz/permit.js";
import { KeyServiceUnavailable } from "../../src/crypto/key-service.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { openVersions, sealVersion, type ItemBody } from "../../src/items/sealing.js";
import { loadSealedRows } from "../../src/items/store.js";
import { createKeyringStore, type KeyringStore } from "../../src/keyring/store.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { bodyOf, openContext, permitFor, seedVersion } from "../helpers/items.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

// Sealing and opening item versions (Task 5; REQ-CRYPT-002, 022, 058, 122, 125; REQ-AUTHZ-043).
describe("sealing item versions", () => {
  let k: Keyed;
  let w: World;
  let appRing: KeyringStore;
  /** A superuser connection to the keyring database: the database writer (CA4) of the tamper tests. */
  let kr: pg.Pool;

  beforeAll(async () => {
    k = await startKeyed();
    w = await makeWorld(k.db.pool);
    appRing = createKeyringStore(runtimeConfig(k.db.cfg));
    kr = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(kr);
  });
  afterAll(async () => {
    await kr.end().catch(() => undefined);
    await appRing.close();
    await k.stop();
  });

  const env = () => ({ keys: k.keys, ring: appRing, pool: k.db.pool, app: k.db.app, clock: k.clock });
  const seedPrivate = (writer = w.alice, scope = w.scopes.priv.alice, body: Partial<ItemBody> = {}) =>
    seedVersion(env(), { orgId: w.orgId, scopeId: scope, scopeKind: "private", status: "private", writer, body });
  const seedPublished = (body: Partial<ItemBody> = {}) =>
    seedVersion(env(), { orgId: w.orgId, scopeId: w.scopes.fin, scopeKind: "group", status: "published", writer: w.carol, versionNumber: 1, body });
  const alerts = async () => (await settleAllAlerts(), await k.db.pool.query<{ kind: string; key_id: string; occurrences: number }>("select kind, operator_ref as key_id, occurrences from integrity_alerts order by id")).rows;
  const failedUnwraps = async () => (await settleAllAlerts(), await k.ring.allKeyLog()).filter((e) => e.event === "unwrap_failed" && e.trigger === "read");
  const open = (ps: Permit[]) => openVersions(ps, openContext(env()));

  it("seals a private version under the writer's person key and opens it again", async () => {
    const external = [{ position: 1, uri: "https://example.com/doc", title: "Doc" }];
    const v = await seedPrivate(w.alice, w.scopes.priv.alice, { title: "T-secret", content: "C-secret", label: "finance", external });
    const r = await open([permitFor(v.ref, w.alice)]);
    expect(r.opened.get(v.id)).toEqual({ title: "T-secret", content: "C-secret", label: "finance", external });
    expect(r.failed).toEqual([]);
    const row = (await k.db.pool.query<{ body: Buffer }>("select body from item_versions where id = $1", [v.id])).rows[0];
    for (const s of ["T-secret", "C-secret", "finance", "example.com"]) expect(row?.body.toString("latin1")).not.toContain(s);
    expect(await appRing.getDataKey(v.dekId, "person")).toMatchObject({ wrapKind: "person", keyRef: 1, aadLayout: 2 });
    expect(await appRing.getDataKey(v.dekId, "shared")).toBeNull();
  });

  it("seals a published version under the shared epoch", async () => {
    const v = await seedPublished({ title: "Public plan" });
    expect(await appRing.getDataKey(v.dekId, "shared")).toMatchObject({ wrapKind: "shared", keyRef: 1 });
    expect(await appRing.getDataKey(v.dekId, "person")).toBeNull();
    expect((await open([permitFor(v.ref, w.alice)])).opened.get(v.id)?.title).toBe("Public plan");
  });

  it("makes one person key for two concurrent first writes, and both versions open", async () => {
    const [a, b] = await Promise.all([seedPrivate(w.bob, w.scopes.priv.bob), seedPrivate(w.bob, w.scopes.priv.bob)]);
    expect(await appRing.getPersonKey(w.bob)).toMatchObject({ handle: w.bob, version: 1 });
    const r = await open([permitFor(a.ref, w.bob), permitFor(b.ref, w.bob)]);
    expect([...r.opened.keys()].sort()).toEqual([a.id, b.id].sort());
  });

  it("counts every wrap on the wrapping key (REQ-CRYPT-023)", async () => {
    await seedPrivate(w.carol, w.scopes.priv.carol);
    const before = (await appRing.getPersonKey(w.carol))?.wrapCount ?? -1;
    await seedPrivate(w.carol, w.scopes.priv.carol);
    await seedPrivate(w.carol, w.scopes.priv.carol);
    expect((await appRing.getPersonKey(w.carol))?.wrapCount).toBe(before + 2);
  });

  it("discarding the key of a version that was never stored removes its data key", async () => {
    const sealed = await sealVersion(k.keys, appRing, { versionId: "iv_never", orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", writerHandle: w.alice, status: "private", body: bodyOf() });
    expect(await appRing.getDataKey(sealed.dekId, "person")).not.toBeNull();
    await sealed.discardNeverStoredKey();
    expect(await appRing.getDataKey(sealed.dekId, "person")).toBeNull();
  });

  it("loads rows for the permitted IDs only, and touches nothing for an empty list", async () => {
    const v = await seedPrivate();
    const other = await seedPrivate();
    const asked: string[][] = [];
    const ctx = {
      ...openContext(env()),
      loadRows: (ids: readonly string[]) => {
        asked.push([...ids]);
        return loadSealedRows(k.db.pool, ids);
      },
    };
    await openVersions([permitFor(v.ref, w.alice)], ctx);
    await openVersions([], ctx);
    expect(asked).toEqual([[v.id]]);
    expect(asked.flat()).not.toContain(other.id);
  });

  describe("fails closed, with one content-free alert, on", () => {
    const failsClosed = async (id: string, permit: Permit, reason: string) => {
      const before = (await alerts()).length;
      const r = await open([permit]);
      expect(r.opened.size).toBe(0);
      expect(r.failed).toEqual([id]);
      const all = await alerts();
      expect(all.length).toBe(before + 1);
      // The kinds of the closed list (`alerts/raise.ts`): `item_` and the failure, or `status_scope` for a status no wrap fits.
      expect(all.at(-1)).toMatchObject({ kind: reason === "bad_state" ? "status_scope" : `item_${reason}`, occurrences: 1 });
    };

    it("a row that no longer matches the row the access decision used", async () => {
      const v = await seedPrivate();
      await k.db.pool.query("update item_versions set scope_id = $2 where id = $1", [v.id, w.scopes.priv.carol]);
      await failsClosed(v.id, permitFor(v.ref, w.alice), "row_mismatch");
    });

    it("a changed scope, with the permit taken from the changed row (AAD comes from the row, REQ-CRYPT-122)", async () => {
      const v = await seedPublished();
      await k.db.pool.query("update item_versions set scope_id = $2, scope_kind = 'org' where id = $1", [v.id, w.scopes.org]);
      // The wrap is selected by the values of the row, and none matches: the data key is missing (REQ-CRYPT-032 item 3).
      await failsClosed(v.id, permitFor({ ...v.ref, scopeId: w.scopes.org }, w.alice), "missing_data_key");
    });

    it("a changed scope, with the keyring record changed to match: the AEAD fails (TC-CRYPT-006, REQ-CRYPT-122)", async () => {
      const v = await seedPublished();
      await k.db.pool.query("update item_versions set scope_id = $2, scope_kind = 'org' where id = $1", [v.id, w.scopes.org]);
      await kr.query("update item_data_keys set scope_id = $2 where dek_id = $1", [v.dekId, w.scopes.org]);
      await failsClosed(v.id, permitFor({ ...v.ref, scopeId: w.scopes.org }, w.alice), "auth_failed");
    });

    it("a changed writer on a person-wrapped version, although the new writer has a person key too", async () => {
      const v = await seedPrivate(w.alice, w.scopes.priv.alice);
      await seedPrivate(w.bob, w.scopes.priv.bob);
      await k.db.pool.query("update item_versions set writer_handle = $2 where id = $1", [v.id, w.bob]);
      await failsClosed(v.id, permitFor({ ...v.ref, writerHandle: w.bob }, w.bob), "missing_data_key");
    });

    it("a changed writer, with the keyring record changed to match: the AEAD fails", async () => {
      const v = await seedPrivate(w.alice, w.scopes.priv.alice);
      await k.db.pool.query("update item_versions set writer_handle = $2 where id = $1", [v.id, w.bob]);
      await kr.query("update item_data_keys set writer_handle = $2 where dek_id = $1", [v.dekId, w.bob]);
      await failsClosed(v.id, permitFor({ ...v.ref, writerHandle: w.bob }, w.bob), "auth_failed");
    });

    it("a status changed across the two wrapping kinds: no scope type fits it, so it is an integrity failure whatever the keyring holds", async () => {
      const a = await seedPrivate();
      await k.db.pool.query("update item_versions set status = 'withheld' where id = $1", [a.id]);
      await failsClosed(a.id, permitFor({ ...a.ref, status: "withheld" }, w.alice), "bad_state");
      const copy = await appRing.getDataKey(a.dekId, "person");
      await appRing.insertDataKey({ ...(copy as NonNullable<typeof copy>), wrapKind: "shared", values: { writerHandle: null, scopeId: w.scopes.priv.alice, statusClass: null, targetScopeId: null } }, { epoch: 1 });
      expect((await open([permitFor({ ...a.ref, status: "withheld" }, w.alice)])).failed).toEqual([a.id]);
    });

    it("bodies swapped between two versions", async () => {
      const a = await seedPrivate();
      const b = await seedPrivate();
      const rows = (await k.db.pool.query<{ id: string; body: Buffer }>("select id, body from item_versions where id = any($1)", [[a.id, b.id]])).rows;
      await k.db.pool.query("update item_versions set body = $2 where id = $1", [a.id, rows.find((r) => r.id === b.id)?.body]);
      await k.db.pool.query("update item_versions set body = $2 where id = $1", [b.id, rows.find((r) => r.id === a.id)?.body]);
      const r = await open([permitFor(a.ref, w.alice), permitFor(b.ref, w.alice)]);
      expect(r.opened.size).toBe(0);
      expect(r.failed.sort()).toEqual([a.id, b.id].sort());
    });

    it("wrapped keys swapped between two versions", async () => {
      const a = await seedPrivate();
      const b = await seedPrivate();
      const da = await appRing.getDataKey(a.dekId, "person");
      const db_ = await appRing.getDataKey(b.dekId, "person");
      await appRing.deleteDataKey(a.dekId);
      await appRing.deleteDataKey(b.dekId);
      await appRing.insertDataKey({ ...(db_ as NonNullable<typeof db_>), dekId: a.dekId }, { person: { handle: w.alice, version: 1 } });
      await appRing.insertDataKey({ ...(da as NonNullable<typeof da>), dekId: b.dekId }, { person: { handle: w.alice, version: 1 } });
      const r = await open([permitFor(a.ref, w.alice), permitFor(b.ref, w.alice)]);
      expect(r.opened.size).toBe(0);
      expect(r.failed.sort()).toEqual([a.id, b.id].sort());
    });

    it("an unknown record layout in the keyring row", async () => {
      const v = await seedPrivate();
      const dk = await appRing.getDataKey(v.dekId, "person");
      await appRing.deleteDataKey(v.dekId);
      await appRing.insertDataKey({ ...(dk as NonNullable<typeof dk>), aadLayout: 9 }, { person: { handle: w.alice, version: 1 } });
      await failsClosed(v.id, permitFor(v.ref, w.alice), "unknown_layout");
    });

    it("an unknown format version in the sealed body", async () => {
      const v = await seedPrivate();
      await k.db.pool.query("update item_versions set body = '\\x02010000'::bytea where id = $1", [v.id]);
      await failsClosed(v.id, permitFor(v.ref, w.alice), "unknown_format");
    });

    it("a body that opens but is not an item body", async () => {
      const v = await seedPrivate(w.alice, w.scopes.priv.alice, { title: 5 as unknown as string });
      await failsClosed(v.id, permitFor(v.ref, w.alice), "bad_body");
    });
  });

  describe("a version whose data key is missing (REQ-CRYPT-058)", () => {
    it("is read as absent, with exactly one alert and one failed-unwrap entry that name the key and not the reader", async () => {
      const v = await seedPrivate();
      await appRing.deleteDataKey(v.dekId);
      const alertsBefore = (await alerts()).length;
      const failedBefore = (await failedUnwraps()).length;
      const r = await open([permitFor(v.ref, w.alice, "agent-x")]);
      expect(r.opened.size).toBe(0);
      expect(r.failed).toEqual([v.id]);
      expect((await alerts()).length).toBe(alertsBefore + 1);
      expect((await alerts()).at(-1)).toEqual({ kind: "item_missing_data_key", key_id: v.dekId, occurrences: 1 });
      const failed = await failedUnwraps();
      expect(failed.length).toBe(failedBefore + 1);
      expect(failed.at(-1)).toMatchObject({ keyId: v.dekId, reason: "missing_data_key", trigger: "read" });
      const text = JSON.stringify(failed.at(-1)) + JSON.stringify((await alerts()).at(-1));
      for (const secret of [w.alice, w.bob, "agent-x", "Quarterly"]) expect(text).not.toContain(secret);
    });

    it("aggregates repeats into the alert's count, with one key log entry per period (REQ-CRYPT-130 items 1 and 8, REQ-CRYPT-044)", async () => {
      const v = await seedPrivate();
      await appRing.deleteDataKey(v.dekId);
      const failedBefore = (await failedUnwraps()).length;
      await open([permitFor(v.ref, w.alice)]);
      await open([permitFor(v.ref, w.bob)]);
      await open([permitFor(v.ref, w.alice)]);
      expect((await failedUnwraps()).length).toBe(failedBefore + 1);
      expect((await alerts()).find((a) => a.key_id === v.dekId)?.occurrences).toBe(3);
      k.clock.advanceMinutes(61);
      await k.keys.tick();
      await open([permitFor(v.ref, w.alice)]);
      // The next period writes its first occurrence into the same row: the count goes on, and the key log records the period's first failed unwrap.
      expect((await failedUnwraps()).length).toBe(failedBefore + 2);
      expect((await alerts()).find((a) => a.key_id === v.dekId)?.occurrences).toBe(4);
    });

    it("logs the failed unwrap even when the alert row already exists, so the serving role cannot pre-empt the key log entry (Cass I2)", async () => {
      const v = await seedPrivate();
      await appRing.deleteDataKey(v.dekId);
      await k.db.app.query("select witan_alert_raise('item_missing_data_key', 'item', null, $1, 1, now())", [v.dekId]);
      const failedBefore = (await failedUnwraps()).length;
      await open([permitFor(v.ref, w.alice)]);
      const failed = await failedUnwraps();
      expect(failed.length).toBe(failedBefore + 1);
      expect(failed.at(-1)).toMatchObject({ keyId: v.dekId, reason: "missing_data_key", trigger: "read" });
    });
  });

  it("lets the key service becoming unavailable through as itself, with no alert", async () => {
    const v = await seedPrivate();
    const before = (await alerts()).length;
    k.clock.advanceMinutes(20); // more than 15 minutes since the last good unwrap
    await expect(open([permitFor(v.ref, w.alice)])).rejects.toBeInstanceOf(KeyServiceUnavailable);
    const input = { versionId: "iv_x", orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private" as const, writerHandle: w.alice, status: "private" as const, body: bodyOf() };
    await expect(sealVersion(k.keys, appRing, input)).rejects.toBeInstanceOf(KeyServiceUnavailable);
    await k.keys.tick();
    expect((await alerts()).length).toBe(before);
    expect((await open([permitFor(v.ref, w.alice)])).opened.size).toBe(1);
  });
});
