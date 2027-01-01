// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { applyRlsSettings } from "../../src/authz/context.js";
import { record, recentListed, recentReads, recordedScope } from "../../src/items/read-log.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

// Recording what a result carries (Task 5; REQ-SEC-070, REQ-SEC-052, REQ-CRYPT-118).
describe("read log record", () => {
  describe("the scope a read is recorded against", () => {
    const v = { scopeId: "sc_own", status: "private", writerHandle: "ph_a", targetScopeId: null as string | null };
    it("is the version's own scope", () => {
      expect(recordedScope(v, "ph_a")).toBe("sc_own");
      expect(recordedScope({ ...v, status: "published", scopeId: "sc_group" }, "ph_b")).toBe("sc_group");
    });
    it("is the target scope for a pending version of another writer (REQ-SEC-052)", () => {
      expect(recordedScope({ ...v, status: "pending", targetScopeId: "sc_target" }, "ph_b")).toBe("sc_target");
    });
    it("is the private scope for the writer's own pending version", () => {
      expect(recordedScope({ ...v, status: "pending", targetScopeId: "sc_target" }, "ph_a")).toBe("sc_own");
    });
  });

  describe("in the database", () => {
    let db: TestDb;
    let w: World;
    beforeAll(async () => {
      db = await startTestDb();
      w = await makeWorld(db.pool);
    });
    afterAll(async () => {
      await db.stop();
    });
    beforeEach(async () => {
      await db.pool.query("delete from readlog.entries");
    });

    async function asAlice<T>(fn: (c: PoolClient) => Promise<T>): Promise<T> {
      const c = await db.app.connect();
      try {
        await c.query("begin");
        await applyRlsSettings(c, { person: w.alice, ownScope: w.scopes.priv.alice, readScopes: [w.scopes.org], privateReadable: true });
        return await fn(c);
      } finally {
        await c.query("rollback").catch(() => undefined);
        c.release();
      }
    }

    it("records every entry under the request's person, in the request's transaction", async () => {
      await asAlice(async (c) => {
        await record(c, w.alice, [
          { versionId: "iv_a", recordedScopeId: w.scopes.org },
          { versionId: "iv_b", recordedScopeId: w.scopes.fin },
        ]);
        const rows = (await c.query<{ person_handle: string; version_id: string; recorded_scope_id: string }>("select * from readlog.entries order by version_id")).rows;
        expect(rows.map((r) => [r.person_handle, r.version_id, r.recorded_scope_id])).toEqual([
          [w.alice, "iv_a", w.scopes.org],
          [w.alice, "iv_b", w.scopes.fin],
        ]);
      });
      expect((await db.pool.query("select 1 from readlog.entries")).rowCount).toBe(0); // rolled back with the request
    });

    it("fails, and so stores nothing, for another person's handle", async () => {
      await asAlice(async (c) => {
        await expect(record(c, w.bob, [{ versionId: "iv_a", recordedScopeId: w.scopes.org }])).rejects.toThrow(/row-level security/);
      });
    });

    it("records nothing, and so cannot fail, for an empty result", async () => {
      await asAlice(async (c) => {
        await record(c, w.alice, []);
      });
    });

    it("reports the latest recorded scope of each version read within the window, and every scope of a `request` entry, for the person only", async () => {
      const add = (person: string, version: string, scope: string, kind?: "request" | "listed") =>
        kind
          ? db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id, kind) values ($1, $2, $3, $4)", [person, version, scope, kind])
          : db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, $2, $3)", [person, version, scope]); // no kind: a read
      await add(w.alice, "iv_a", w.scopes.fin);
      await add(w.alice, "iv_a", w.scopes.org); // a later read: separate statements, so a later now()
      await add(w.bob, "iv_b", w.scopes.org);
      await add(w.alice, "iv_c", w.scopes.fin);
      await add(w.alice, "iv_c", w.scopes.other, "request"); // newer, in another scope: both count (REQ-SEC-070 item 5)
      await add(w.alice, "iv_d", w.scopes.fin, "request");
      await add(w.alice, "iv_d", w.scopes.fin, "request"); // the same again: one entry
      await add(w.alice, "iv_d", w.scopes.org, "request");
      await add(w.alice, "iv_a", w.scopes.other, "listed"); // a title, newer: it takes no part, and does not replace the read (REQ-SEC-084 item 2)
      await add(w.alice, "iv_e", w.scopes.fin, "listed");
      await add(w.alice, "iv_e", w.scopes.fin, "listed");
      const got = await asAlice((c) => recentReads(c, w.alice));
      expect((await asAlice((c) => recentListed(c, w.alice))).map((r) => `${r.versionId} ${r.recordedScopeId}`).sort()).toEqual([`iv_a ${w.scopes.other}`, `iv_e ${w.scopes.fin}`].sort());
      expect(got.map((r) => `${r.versionId} ${r.recordedScopeId} ${r.kind}`).sort()).toEqual(
        [`iv_a ${w.scopes.org} read`, `iv_c ${w.scopes.fin} read`, `iv_c ${w.scopes.other} request`, `iv_d ${w.scopes.fin} request`, `iv_d ${w.scopes.org} request`].sort(),
      );
    });
  });
});
