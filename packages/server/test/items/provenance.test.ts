// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { applyRlsSettings } from "../../src/authz/context.js";
import { ID_PREFIXES, mintId } from "../../src/ids.js";
import { snapshotForWrite, type SnapshotRow } from "../../src/items/provenance.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

// Write-time provenance (Task 5; REQ-PROV-005, 007, 011, 012; REQ-SEC-035, 050, 057, 059).
describe("write-time provenance", () => {
  let db: TestDb;
  let w: World;

  beforeAll(async () => {
    db = await startTestDb();
    w = await makeWorld(db.pool);
  });
  afterAll(async () => {
    await db.stop();
  });
  // Each test starts with an empty read log (the owner may delete here; no role may in the product).
  beforeEach(async () => {
    await db.pool.query("delete from readlog.entries");
  });

  /** A version row with a placeholder body (provenance reads class M only). */
  async function raw(o: { scope: string; kind: "private" | "group" | "org"; status?: string; writer: string }): Promise<string> {
    const id = mintId(ID_PREFIXES.version);
    const status = o.status ?? (o.kind === "private" ? "private" : "published");
    await db.pool.query(
      `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, writer_handle, agent_written, trust_level, version_number, dek_id, body)
       values ($1, $2, $3, $4, $5, $6, $7, true, 'unreviewed', $8, $9, '\\x00')`,
      [id, mintId(ID_PREFIXES.item), w.orgId, o.scope, o.kind, status, o.writer, o.kind === "private" ? null : 1, mintId(ID_PREFIXES.dataKey)],
    );
    return id;
  }
  const source = (version: string, src: string, scope: string, kind: "declared" | "observed" | "chain", via: string | null = null) =>
    db.pool.query("insert into version_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind) values ($1, $2, $3, $4, $5)", [version, src, scope, via, kind]);
  const read = (person: string, version: string, scope: string) =>
    db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, $2, $3)", [person, version, scope]);

  /** Runs `fn` in a transaction as the app role with the request settings of `person`. */
  async function asRequest<T>(person: "alice" | "bob" | "carol", privateReadable: boolean, fn: (c: PoolClient) => Promise<T>): Promise<T> {
    const c = await db.app.connect();
    try {
      await c.query("begin isolation level repeatable read");
      await applyRlsSettings(c, { person: w[person], ownScope: w.scopes.priv[person], readScopes: [w.scopes.org, w.scopes.fin], privateReadable });
      return await fn(c);
    } finally {
      await c.query("rollback").catch(() => undefined);
      c.release();
    }
  }
  const snap = (c: PoolClient, person: "alice" | "bob" | "carol", declared: Array<{ versionId: string; recordedScopeId: string }> = []) =>
    snapshotForWrite(c, { person: w[person], privateScopeId: w.scopes.priv[person], declared });
  const byId = (rows: SnapshotRow[]) => Object.fromEntries(rows.map((r) => [r.versionId, r]));

  it("records what the person read, through any agent, and nothing another person read", async () => {
    const a = await raw({ scope: w.scopes.fin, kind: "group", writer: w.carol });
    const b = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    await read(w.alice, a, w.scopes.fin);
    await read(w.bob, b, w.scopes.org);
    const rows = await asRequest("alice", true, (c) => snap(c, "alice"));
    expect(byId(rows)).toEqual({ [a]: { versionId: a, recordedScopeId: w.scopes.fin, viaVersionId: null, kind: "observed" } });
  });

  it("keeps the declared list as given, and a source that is both declared and observed is one declared row", async () => {
    const a = await raw({ scope: w.scopes.fin, kind: "group", writer: w.carol });
    const b = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    await read(w.carol, a, w.scopes.fin);
    const rows = await asRequest("carol", true, (c) =>
      snap(c, "carol", [
        { versionId: a, recordedScopeId: w.scopes.fin },
        { versionId: b, recordedScopeId: w.scopes.org },
      ]),
    );
    expect(rows.filter((r) => r.versionId === a)).toEqual([{ versionId: a, recordedScopeId: w.scopes.fin, viaVersionId: null, kind: "declared" }]);
    expect(rows.filter((r) => r.versionId === b)[0]?.kind).toBe("declared");
  });

  it("leaves out reads older than the observation window, and uses the database clock for it", async () => {
    const old = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    const fresh = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    await db.pool.query("update readlog.settings set window_seconds = 60");
    try {
      await db.pool.query(
        `do $$ declare slot timestamptz := to_timestamp(floor(extract(epoch from now()) / 1800) * 1800);
         begin execute format('create table readlog.entries_ptest partition of readlog.entries for values from (%L) to (%L)', slot - interval '30 minutes', slot); end $$`,
      );
      await db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id, read_at) values ($1, $2, $3, now() - interval '31 minutes')", [w.bob, old, w.scopes.org]);
      await read(w.bob, fresh, w.scopes.org);
      const rows = await asRequest("bob", true, (c) => snap(c, "bob"));
      expect(rows.map((r) => r.versionId)).toEqual([fresh]);
    } finally {
      await db.pool.query("update readlog.settings set window_seconds = 28800");
      await db.pool.query("drop table readlog.entries_ptest");
    }
  });

  it("follows the writer's own private versions: their declared and observed sources join the effective set, recursively", async () => {
    const s1 = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    const s2 = await raw({ scope: w.scopes.fin, kind: "group", writer: w.carol });
    const inner = await raw({ scope: w.scopes.priv.alice, kind: "private", writer: w.alice });
    await source(inner, s2, w.scopes.fin, "observed");
    const outer = await raw({ scope: w.scopes.priv.alice, kind: "private", writer: w.alice });
    await source(outer, s1, w.scopes.org, "declared");
    await source(outer, inner, w.scopes.priv.alice, "declared");
    const rows = await asRequest("alice", true, (c) => snap(c, "alice", [{ versionId: outer, recordedScopeId: w.scopes.priv.alice }]));
    const m = byId(rows);
    expect(m[outer]).toMatchObject({ kind: "declared", viaVersionId: null });
    expect(m[s1]).toMatchObject({ kind: "observed", recordedScopeId: w.scopes.org });
    expect(m[inner]).toMatchObject({ kind: "observed", recordedScopeId: w.scopes.priv.alice });
    expect(m[s2]).toMatchObject({ kind: "observed", recordedScopeId: w.scopes.fin });
  });

  it("does the same when the agent may not read the private scope", async () => {
    const s1 = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    const note = await raw({ scope: w.scopes.priv.alice, kind: "private", writer: w.alice });
    await source(note, s1, w.scopes.org, "observed");
    await read(w.alice, note, w.scopes.priv.alice); // read earlier through another agent
    const rows = await asRequest("alice", false, async (c) => {
      expect((await c.query("select 1 from item_versions where id = $1", [note])).rowCount).toBe(0); // invisible to this request
      return snap(c, "alice");
    });
    expect(byId(rows)[s1]).toMatchObject({ kind: "observed" });
  });

  it("does not follow another person's private version, and the function refuses to hand out its sources", async () => {
    const hidden = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    const bobsNote = await raw({ scope: w.scopes.priv.bob, kind: "private", writer: w.bob });
    await source(bobsNote, hidden, w.scopes.org, "declared");
    const rows = await asRequest("alice", true, (c) => snap(c, "alice", [{ versionId: bobsNote, recordedScopeId: w.scopes.priv.bob }]));
    expect(rows.map((r) => r.versionId)).toEqual([bobsNote]);
    await asRequest("alice", true, async (c) => {
      expect((await c.query("select * from witan_source_rows($1::text[])", [[bobsNote]])).rowCount).toBe(0);
    });
    await asRequest("bob", false, async (c) => {
      expect((await c.query("select * from witan_source_rows($1::text[])", [[bobsNote]])).rowCount).toBe(1);
    });
  });

  it("copies the source chain of every source, with the version it was reached through", async () => {
    const r1 = mintId(ID_PREFIXES.version);
    const r2 = mintId(ID_PREFIXES.version);
    const s = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    await source(s, r1, w.scopes.fin, "declared");
    await source(s, r2, w.scopes.other, "chain", r1);
    await read(w.alice, s, w.scopes.org);
    const rows = await asRequest("alice", true, (c) => snap(c, "alice"));
    const m = byId(rows);
    expect(m[s]).toMatchObject({ kind: "observed", viaVersionId: null });
    expect(m[r1]).toEqual({ versionId: r1, recordedScopeId: w.scopes.fin, viaVersionId: s, kind: "chain" });
    expect(m[r2]).toEqual({ versionId: r2, recordedScopeId: w.scopes.other, viaVersionId: r1, kind: "chain" });
  });

  it("never truncates the chain (REQ-PROV-012): 400 ancestors are all recorded", async () => {
    const s = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    const ancestors = Array.from({ length: 400 }, () => mintId(ID_PREFIXES.version));
    await db.pool.query(
      "insert into version_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind) select $1, a, $2, null, 'chain' from unnest($3::text[]) a",
      [s, w.scopes.fin, ancestors],
    );
    await read(w.carol, s, w.scopes.org);
    const rows = await asRequest("carol", true, (c) => snap(c, "carol"));
    for (const a of ancestors) expect(byId(rows)[a]).toMatchObject({ kind: "chain", viaVersionId: s });
    expect(rows.filter((r) => r.kind === "chain").length).toBeGreaterThanOrEqual(400);
  });

  it("lists each source once, so a source reached twice keeps its direct entry", async () => {
    const a = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    const b = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    await source(a, b, w.scopes.org, "declared");
    await read(w.carol, a, w.scopes.org);
    await read(w.carol, b, w.scopes.org);
    const rows = await asRequest("carol", true, (c) => snap(c, "carol"));
    expect(rows.filter((r) => r.versionId === b)).toEqual([{ versionId: b, recordedScopeId: w.scopes.org, viaVersionId: null, kind: "observed" }]);
  });
});
