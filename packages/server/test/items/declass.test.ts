// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { applyRlsSettings } from "../../src/authz/context.js";
import { openProposal, qualifyingStewards, removedSourceWalk, requirementScopes } from "../../src/items/declass.js";
import type { SnapshotRow } from "../../src/items/provenance.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

const row = (versionId: string, recordedScopeId: string, kind: SnapshotRow["kind"] = "declared", viaVersionId: string | null = null): SnapshotRow => ({ versionId, recordedScopeId, kind, viaVersionId });
const ids = (r: Array<{ versionId: string }>) => r.map((x) => x.versionId).sort();

// The removed-source walk (REQ-SEC-059): a pure function of the stored snapshot and the set of removed versions.
describe("removedSourceWalk", () => {
  it("every direct member is checked, published or not; a chain entry is not reached while its via version is still there", () => {
    const rows = [row("a", "s1"), row("b", "s2", "observed"), row("c", "s3", "chain", "a")];
    expect(ids(removedSourceWalk(rows, new Set()))).toEqual(["a", "b"]);
  });
  it("a source behind a removed one is asked for only when it is removed too", () => {
    const rows = [row("a", "s1"), row("c", "s3", "chain", "a"), row("d", "s4", "chain", "c"), row("e", "s5", "chain", "d")];
    expect(ids(removedSourceWalk(rows, new Set(["a"])))).toEqual(["a"]);
    expect(ids(removedSourceWalk(rows, new Set(["a", "c"])))).toEqual(["a", "c"]);
    expect(ids(removedSourceWalk(rows, new Set(["a", "d"])))).toEqual(["a"]); // d is behind c, which is still there
    expect(ids(removedSourceWalk(rows, new Set(["a", "c", "d", "e"])))).toEqual(["a", "c", "d", "e"]);
  });
  it("a version that is still published or superseded stops the walk (it is checked, not looked through)", () => {
    const rows = [row("a", "s1"), row("c", "s3", "chain", "a"), row("d", "s4", "chain", "c")];
    expect(ids(removedSourceWalk(rows, new Set(["c"])))).toEqual(["a"]); // a is not removed: c and d are not reached
  });
  it("cycles end: each version is expanded once", () => {
    const rows = [row("a", "s1"), row("b", "s2", "chain", "a"), row("a", "s1", "chain", "b")];
    expect(ids(removedSourceWalk(rows, new Set(["a", "b"])))).toEqual(["a", "b"]);
  });
  it("the same version recorded in two scopes is judged in each", () => {
    const rows = [row("a", "s1"), row("a", "s2", "observed")];
    expect(removedSourceWalk(rows, new Set()).map((r) => r.recordedScopeId).sort()).toEqual(["s1", "s2"]);
  });
  it("a long chain through removed versions is walked to its end", () => {
    const rows = [row("v0", "s0")];
    const removed = new Set(["v0"]);
    for (let i = 1; i <= 500; i++) {
      rows.push(row(`v${i}`, `s${i}`, "chain", `v${i - 1}`));
      removed.add(`v${i}`);
    }
    expect(removedSourceWalk(rows, removed)).toHaveLength(501);
  });
});

describe("the requirement over the stored snapshot, stewards and readiness", () => {
  let e: ToolEnv;
  beforeAll(async () => {
    e = await startToolEnv();
  });
  afterAll(async () => {
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
    await e.k.db.pool.query("delete from scope_stewards");
  });

  const db = () => e.k.db.pool;
  const pending = (target: string, kind: "group" | "org" = "group") =>
    e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "pending", writer: e.w.alice, title: "P", content: "p", target: { id: target, kind } });
  const open = async (id: string, target: string, scopeIds: string[]) =>
    openProposal(db(), { versionId: id, writerHandle: e.w.alice, targetScopeId: target, scopeIds, at: e.k.clock.now() });
  const states = async (id: string) =>
    (await db().query<{ recorded_scope_id: string; state: string }>("select recorded_scope_id, state from declassifications where proposal_version_id = $1 order by recorded_scope_id", [id])).rows;
  /** Readiness has one definition, the database function the steward policy uses (Kai PB1, fix round 1 item 14). */
  const isReady = async (_db: unknown, id: string): Promise<boolean> =>
    (await db().query<{ r: boolean }>("select witan_proposal_ready(v.id, v.target_scope_id) as r from item_versions v where v.id = $1", [id])).rows[0]?.r === true;
  /** `fn` on an app-role connection, in a transaction that is rolled back, with the given request settings (or none). */
  async function asApp<T>(settings: Parameters<typeof applyRlsSettings>[1] | null, fn: (c: import("pg").PoolClient) => Promise<T>): Promise<T> {
    const c = await e.k.db.app.connect();
    try {
      await c.query("begin");
      if (settings) await applyRlsSettings(c, settings);
      return await fn(c);
    } finally {
      await c.query("rollback").catch(() => undefined);
      c.release();
    }
  }
  const personId = async (h: string) => (await db().query<{ id: string }>("select id from persons where person_handle = $1", [h])).rows[0]?.id as string;

  describe("requirementScopes (REQ-SEC-036)", () => {
    it("the org scope, the target and the writer's own private scope are compatible; any other scope, a private scope of someone else included, is not", async () => {
      const rows = [row("a", e.w.scopes.org), row("b", e.w.scopes.fin), row("c", e.w.scopes.priv.alice), row("d", e.w.scopes.other), row("f", e.w.scopes.priv.bob)];
      const got = await requirementScopes(db(), { rows, listed: [], targetScopeId: e.w.scopes.fin, ownPrivateScopeId: e.w.scopes.priv.alice });
      expect(got).toEqual([e.w.scopes.other, e.w.scopes.priv.bob].sort());
      const toOrg = await requirementScopes(db(), { rows, listed: [], targetScopeId: e.w.scopes.org, ownPrivateScopeId: e.w.scopes.priv.alice });
      expect(toOrg).toEqual([e.w.scopes.fin, e.w.scopes.other, e.w.scopes.priv.bob].sort());
    });
    it("an entry reached only through a removed version counts; one behind a published version does not", async () => {
      const published = await e.put({ scope: e.w.scopes.org, kind: "org", status: "published", writer: e.w.carol, title: "Pub", content: "x" });
      const withheld = await e.put({ scope: e.w.scopes.org, kind: "org", status: "withheld", writer: e.w.carol, title: "Wh", content: "x" });
      const rows = [row(published, e.w.scopes.org), row(withheld, e.w.scopes.org), row("x1", e.w.scopes.other, "chain", withheld), row("x2", e.w.scopes.priv.bob, "chain", published)];
      const got = await requirementScopes(db(), { rows, listed: [], targetScopeId: e.w.scopes.org, ownPrivateScopeId: e.w.scopes.priv.alice });
      expect(got).toEqual([e.w.scopes.other]);
    });
    it("a source that is private, waiting, or published in another place is looked through", async () => {
      const { org, fin, other, priv } = e.w.scopes;
      const put = (scope: string, kind: "private" | "group" | "org", status: "private" | "pending" | "published" | "superseded") =>
        e.put({ scope, kind, status, writer: e.w.bob, title: "Between", content: "x", ...(status === "pending" ? { target: { id: org, kind: "org" as const } } : {}) });
      const asked = async (between: string) =>
        requirementScopes(db(), { rows: [row(between, org, "observed"), row("iv_gone", other, "chain", between)], listed: [], targetScopeId: org, ownPrivateScopeId: priv.alice });
      for (const between of [await put(priv.bob, "private", "private"), await put(priv.bob, "private", "pending"), await put(priv.bob, "private", "superseded"), await put(fin, "group", "published")]) {
        expect(await asked(between)).toEqual([other]);
      }
      for (const between of [await put(org, "org", "published"), await put(org, "org", "superseded")]) expect(await asked(between)).toEqual([]);
    });
  });

  describe("openProposal and readiness (Kai PI10)", () => {
    it("a proposal whose requirements were never computed is not ready; one with no requirement is", async () => {
      const id = await pending(e.w.scopes.org, "org");
      await db().query("insert into proposals (version_id, writer_handle, target_scope_id, state) values ($1, $2, $3, 'open')", [id, e.w.alice, e.w.scopes.org]);
      expect(await isReady(db(), id)).toBe(false);
      await open(id, e.w.scopes.org, []);
      expect(await isReady(db(), id)).toBe(true);
    });
    it("a required or rejected requirement makes it not ready; a confirmed one does not", async () => {
      const id = await pending(e.w.scopes.org, "org");
      await open(id, e.w.scopes.org, [e.w.scopes.fin]);
      expect(await isReady(db(), id)).toBe(false);
      await db().query("update declassifications set state = 'rejected' where proposal_version_id = $1", [id]);
      expect(await isReady(db(), id)).toBe(false);
      await db().query("update declassifications set state = 'confirmed', confirmed_by = $2, confirmed_at = now() where proposal_version_id = $1", [id, e.w.carol]);
      expect(await isReady(db(), id)).toBe(true);
    });
    it("opening again after a withdrawal resets: a requirement still needed is required again, one no longer needed is void", async () => {
      const id = await pending(e.w.scopes.org, "org");
      await open(id, e.w.scopes.org, [e.w.scopes.fin, e.w.scopes.other]);
      await db().query("update declassifications set state = 'confirmed', confirmed_by = $2, confirmed_at = now() where proposal_version_id = $1", [id, e.w.carol]);
      await open(id, e.w.scopes.org, [e.w.scopes.fin]);
      expect(await states(id)).toEqual([e.w.scopes.fin, e.w.scopes.other].sort().map((s) => ({ recorded_scope_id: s, state: s === e.w.scopes.fin ? "required" : "void" })));
      expect(await isReady(db(), id)).toBe(false);
    });
    it("a requirement is one per proposal and recorded scope: the same scope twice is one row", async () => {
      const id = await pending(e.w.scopes.org, "org");
      await open(id, e.w.scopes.org, [e.w.scopes.fin]);
      await open(id, e.w.scopes.org, [e.w.scopes.fin]);
      expect(await states(id)).toHaveLength(1);
    });
    it("the table holds no title, content or source ID: only a version, a scope, a state, a handle and times", async () => {
      const cols = (await db().query<{ column_name: string }>("select column_name from information_schema.columns where table_name = 'declassifications' order by column_name")).rows.map((r) => r.column_name);
      expect(cols).toEqual(["confirmed_at", "confirmed_by", "created_at", "id", "proposal_version_id", "recorded_scope_id", "state"]);
    });
  });

  describe("qualifyingStewards (REQ-SEC-037)", () => {
    it("a steward of the recorded scope qualifies when they are also a member of every other scope with a requirement", async () => {
      const id = await pending(e.w.scopes.org, "org");
      await open(id, e.w.scopes.org, [e.w.scopes.fin, e.w.scopes.other]);
      await db().query("insert into scope_stewards (scope_id, person_id) values ($1, $2)", [e.w.scopes.fin, await personId(e.w.carol)]);
      // carol steers Finance but is not in the HR group, so the proposal's content might carry HR material she may not see: nobody qualifies for Finance.
      expect(await qualifyingStewards(db(), id, e.w.scopes.fin)).toEqual([]);
      // Without the second requirement carol qualifies.
      await open(id, e.w.scopes.org, [e.w.scopes.fin]);
      expect(await qualifyingStewards(db(), id, e.w.scopes.fin)).toEqual([e.w.carol]);
    });
    it("a steward of the recorded scope who is no longer a member of it does not qualify (REQ-PRIN-016; final review S8)", async () => {
      const id = await pending(e.w.scopes.org, "org");
      await open(id, e.w.scopes.org, [e.w.scopes.fin]);
      await db().query("insert into scope_stewards (scope_id, person_id) values ($1, $2)", [e.w.scopes.fin, await personId(e.w.carol)]);
      expect(await qualifyingStewards(db(), id, e.w.scopes.fin)).toEqual([e.w.carol]);
      const left = await db().query<{ group_id: string }>(
        "delete from group_members where person_id = $1 and group_id in (select group_id from scope_groups where scope_id = $2) returning group_id",
        [await personId(e.w.carol), e.w.scopes.fin],
      );
      try {
        expect(left.rowCount).toBeGreaterThan(0);
        expect(await qualifyingStewards(db(), id, e.w.scopes.fin)).toEqual([]);
        // The page of the requirement is not offered to them either: the confirm function answers for nobody who does not qualify.
        expect((await db().query<{ ok: boolean }>("select witan_declass_open($1, $2) as ok", [id, e.w.scopes.fin])).rows[0]?.ok).toBe(true);
      } finally {
        for (const r of left.rows) await db().query("insert into group_members (group_id, person_id) values ($1, $2) on conflict do nothing", [r.group_id, await personId(e.w.carol)]);
      }
    });
    it("a disabled person never qualifies, and the stewards of the org scope are the active admins", async () => {
      const id = await pending(e.w.scopes.org, "org");
      await open(id, e.w.scopes.org, [e.w.scopes.fin]);
      await db().query("insert into scope_stewards (scope_id, person_id) values ($1, $2)", [e.w.scopes.fin, await personId(e.w.dan)]);
      expect(await qualifyingStewards(db(), id, e.w.scopes.fin)).toEqual([]); // dan is disabled
      const toFin = await pending(e.w.scopes.fin);
      await open(toFin, e.w.scopes.fin, [e.w.scopes.org]);
      const admins = (await db().query<{ person_handle: string }>("select p.person_handle from persons p join users u on u.person_id = p.id where u.is_admin and u.status = 'active'")).rows.map((r) => r.person_handle).sort();
      expect(await qualifyingStewards(db(), toFin, e.w.scopes.org)).toEqual(admins);
    });
    it("a void requirement does not count against a steward", async () => {
      const id = await pending(e.w.scopes.org, "org");
      await open(id, e.w.scopes.org, [e.w.scopes.fin, e.w.scopes.other]);
      await db().query("update declassifications set state = 'void' where proposal_version_id = $1 and recorded_scope_id = $2", [id, e.w.scopes.other]);
      await db().query("insert into scope_stewards (scope_id, person_id) values ($1, $2)", [e.w.scopes.fin, await personId(e.w.carol)]);
      expect(await qualifyingStewards(db(), id, e.w.scopes.fin)).toEqual([e.w.carol]);
    });
  });

  describe("on the app role (fix round 1, items 2 and 3; Kai I1, I2, N4; Remy 2)", () => {
    /** A proposal of alice to the org scope with requirements for Finance and People; carol stewards Finance and is not in the People group. */
    const setup = async () => {
      const id = await pending(e.w.scopes.org, "org");
      await open(id, e.w.scopes.org, [e.w.scopes.fin, e.w.scopes.other]);
      await db().query("insert into scope_stewards (scope_id, person_id) values ($1, $2)", [e.w.scopes.fin, await personId(e.w.carol)]);
      return id;
    };
    const carolSettings = () => ({ person: e.w.carol, ownScope: e.w.scopes.priv.carol, readScopes: [e.w.scopes.fin, e.w.scopes.org], privateReadable: true });

    it("qualification is the same on a connection that cannot see the proposal: with no settings, or as the steward, a non-qualifying steward is not listed", async () => {
      const id = await setup();
      for (const settings of [null, carolSettings()]) {
        expect(await asApp(settings, (c) => qualifyingStewards(c, id, e.w.scopes.fin))).toEqual([]);
      }
      await open(id, e.w.scopes.org, [e.w.scopes.fin]);
      for (const settings of [null, carolSettings()]) {
        expect(await asApp(settings, (c) => qualifyingStewards(c, id, e.w.scopes.fin))).toEqual([e.w.carol]);
      }
    });

    it("the requirement rows are the writer's alone: not visible to a steward of the target, a steward of the source, or with the declassification setting", async () => {
      const id = await setup();
      const count = (c: import("pg").PoolClient) => c.query<{ n: number }>("select count(*)::int as n from declassifications where proposal_version_id = $1", [id]).then((r) => r.rows[0]?.n);
      const writer = { person: e.w.alice, ownScope: e.w.scopes.priv.alice, readScopes: [], privateReadable: true };
      expect(await asApp(writer, count)).toBe(2);
      expect(await asApp(null, count)).toBe(0);
      expect(await asApp({ ...carolSettings(), declassScope: e.w.scopes.fin }, count)).toBe(0);
      expect(await asApp({ ...carolSettings(), stewardScopes: [e.w.scopes.org] }, count)).toBe(0);
    });

    it("an app-role statement cannot insert a requirement that is already confirmed", async () => {
      const id = await pending(e.w.scopes.org, "org");
      await db().query("insert into proposals (version_id, writer_handle, target_scope_id, requirements_computed_at) values ($1, $2, $3, now())", [id, e.w.alice, e.w.scopes.org]);
      const writer = { person: e.w.alice, ownScope: e.w.scopes.priv.alice, readScopes: [], privateReadable: true };
      await expect(
        asApp(writer, (c) => c.query("insert into declassifications (proposal_version_id, recorded_scope_id, state, confirmed_by, confirmed_at) values ($1, $2, 'confirmed', 'ph_x', now())", [id, e.w.scopes.fin])),
      ).rejects.toThrow(/row-level security/);
      await asApp(writer, (c) => c.query("insert into declassifications (proposal_version_id, recorded_scope_id) values ($1, $2)", [id, e.w.scopes.fin]));
    });

    it("the declassification is not offered while a source of the proposal is another writer's pending version (REQ-SEC-052, TC-LEAK-084)", async () => {
      const id = await setup();
      const bobPending = await e.put({ scope: e.w.scopes.priv.bob, kind: "private", status: "pending", writer: e.w.bob, title: "B", content: "b", target: { id: e.w.scopes.other, kind: "group" } });
      const open1 = async () => (await db().query<{ o: boolean }>("select witan_declass_open($1, $2) as o", [id, e.w.scopes.fin])).rows[0]?.o;
      expect(await open1()).toBe(true);
      await db().query("insert into version_sources (version_id, source_version_id, recorded_scope_id, kind) values ($1, $2, $3, 'observed')", [id, bobPending, e.w.scopes.other]);
      expect(await open1()).toBe(false);
      await db().query("update item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = $1", [bobPending]);
      expect(await open1()).toBe(true);
    });
  });

  describe("migration 0040: existing pending versions get their requirements from the stored snapshot", () => {
    it("the data step creates a requirement for each incompatible recorded scope, counts the removed walk, and marks the proposal computed", async () => {
      const id = await pending(e.w.scopes.org, "org");
      await db().query("insert into proposals (version_id, writer_handle, target_scope_id, state) values ($1, $2, $3, 'open')", [id, e.w.alice, e.w.scopes.org]);
      const src = (v: string, scope: string, kind: string, via: string | null) =>
        db().query("insert into version_sources (version_id, source_version_id, recorded_scope_id, kind, via_version_id) values ($1, $2, $3, $4, $5)", [id, v, scope, kind, via]);
      await src("iv_direct", e.w.scopes.fin, "observed", null);
      await src("iv_gone", e.w.scopes.org, "declared", null);
      await src("iv_behind", e.w.scopes.other, "chain", "iv_gone");
      const sql = readFileSync(new URL("../../migrations/0040_declassification.sql", import.meta.url), "utf8");
      const start = sql.indexOf("insert into declassifications (proposal_version_id, recorded_scope_id)");
      const end = sql.indexOf("-- Down Migration");
      await db().query("delete from declassifications");
      await db().query("update proposals set requirements_computed_at = null");
      await db().query(sql.slice(start, end));
      // None of the sources is in the item store, so all are removed: the entry behind iv_gone is reached too.
      expect((await states(id)).map((r) => r.recorded_scope_id)).toEqual([e.w.scopes.fin, e.w.scopes.other].sort());
      expect((await db().query("select requirements_computed_at from proposals where version_id = $1", [id])).rows[0].requirements_computed_at).not.toBeNull();
    });
  });
});
