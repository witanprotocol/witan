// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { applyRlsSettings } from "../../src/authz/context.js";
import { ID_PREFIXES, mintId } from "../../src/ids.js";
import { requirementScopes } from "../../src/items/declass.js";
import { insertListedScopes, listedScopesForWrite } from "../../src/items/listed.js";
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
  const source = (version: string, src: string, scope: string, kind: SnapshotRow["kind"], via: string | null = null) =>
    db.pool.query("insert into version_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind) values ($1, $2, $3, $4, $5)", [version, src, scope, via, kind]);
  const read = (person: string, version: string, scope: string, kind: "read" | "request" | "listed" = "read") =>
    db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id, kind) values ($1, $2, $3, $4)", [person, version, scope, kind]);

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
  /** The direct row of each version (rows are sorted with the direct one first); a version's chain edges are checked by filtering `rows`. */
  const byId = (rows: SnapshotRow[]) => Object.fromEntries([...rows].reverse().map((r) => [r.versionId, r]));

  /**
   * A writer who keeps writing: each new private version observes every earlier one (each brain_remember answer is a read), as an agent does. The
   * snapshot of each write is stored as the version's rows, in one statement. Returns the last snapshot, the rows the last snapshot read and its time.
   */
  async function burst(k: number): Promise<{ last: SnapshotRow[]; fetched: number; ms: number }> {
    let last: SnapshotRow[] = [];
    let fetched = 0;
    let ms = 0;
    for (let i = 0; i < k; i++) {
      const v = await raw({ scope: w.scopes.priv.alice, kind: "private", writer: w.alice });
      fetched = 0;
      const t0 = performance.now();
      last = await asRequest("alice", true, (c) => {
        const counting = {
          query: async (...a: unknown[]) => {
            const r = await (c.query as unknown as (...x: unknown[]) => Promise<{ rows: unknown[] }>)(...a);
            fetched += r.rows.length;
            return r;
          },
        } as unknown as Pick<PoolClient, "query">;
        return snapshotForWrite(counting, { person: w.alice, privateScopeId: w.scopes.priv.alice, declared: [] });
      });
      ms = performance.now() - t0;
      await db.pool.query(
        "insert into version_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind) select $1, a, b, c, d from unnest($2::text[], $3::text[], $4::text[], $5::text[]) as t(a, b, c, d)",
        [v, last.map((r) => r.versionId), last.map((r) => r.recordedScopeId), last.map((r) => r.viaVersionId), last.map((r) => r.kind)],
      );
      await read(w.alice, v, w.scopes.priv.alice);
    }
    return { last, fetched, ms };
  }

  // REQ-SEC-059 as ruled on 2026-12-03 (BP-20 run4 item 7, Kai's option 2): the chain records only shared ancestry, so a burst of private notes adds none.
  it("a burst of own private versions: the k-th snapshot is the k-1 direct rows and no chain row, read in about k rows", async () => {
    const k = 24;
    const { last, fetched } = await burst(k);
    expect(last).toHaveLength(k - 1);
    expect(last.every((r) => r.kind === "observed" && r.viaVersionId === null)).toBe(true);
    expect(fetched, `rows read from the store for a snapshot of ${last.length} rows`).toBeLessThan(last.length * 4 + 20);
  });

  it("the 1000th sequential write of one person stays within a second and holds 999 rows", { timeout: 300_000 }, async () => {
    const { last, ms } = await burst(1000);
    expect(last).toHaveLength(999);
    expect(ms, "time of the 1000th snapshot").toBeLessThan(1000);
  });

  it("the chain keeps shared ancestry through own private versions, and not the private versions themselves (TC-POIS-042 shape)", async () => {
    // alice reads X (whose own source is F, in G-fin), writes N1 (E = {X}), then N2 (E = {X, N1}). N2's chain is F via X once; X and N1 are direct rows.
    const f = mintId(ID_PREFIXES.version);
    const x = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    await source(x, f, w.scopes.fin, "declared");
    await read(w.alice, x, w.scopes.org);
    const n1 = await raw({ scope: w.scopes.priv.alice, kind: "private", writer: w.alice });
    for (const r of await asRequest("alice", true, (c) => snap(c, "alice"))) await source(n1, r.versionId, r.recordedScopeId, r.kind, r.viaVersionId);
    await read(w.alice, n1, w.scopes.priv.alice);
    const rows = await asRequest("alice", true, (c) => snap(c, "alice"));
    expect(rows.map((r) => `${r.kind}:${r.versionId}:${r.viaVersionId ?? ""}`).sort()).toEqual(
      [`observed:${x}:`, `observed:${n1}:`, `chain:${f}:${x}`].sort(),
    );
  });

  it("an entry whose recorded scope is private is not recorded in the chain, but the shared source beside it is (TC-POIS-043 shape)", async () => {
    // alice's published Z1 has the private note N0 (recorded in alice's private scope) and the shared F1 as sources. bob reads Z1.
    const f1 = await raw({ scope: w.scopes.fin, kind: "group", writer: w.carol });
    const n0 = mintId(ID_PREFIXES.version);
    const z1 = await raw({ scope: w.scopes.org, kind: "org", writer: w.alice });
    await source(z1, n0, w.scopes.priv.alice, "observed");
    await source(z1, f1, w.scopes.fin, "observed");
    await read(w.bob, z1, w.scopes.org);
    const rows = await asRequest("bob", true, (c) => snap(c, "bob"));
    expect(rows.map((r) => `${r.kind}:${r.versionId}:${r.viaVersionId ?? ""}`).sort()).toEqual([`observed:${z1}:`, `chain:${f1}:${z1}`].sort());
  });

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
    await db.pool.query("update read_log_state set window_seconds = 60");
    let createdPprev = false;
    try {
      // CI crossed a half hour while the suite ran (the test database was migrated in the previous slot), so the previous slot's partition can already
      // exist under the server's own name, and a second one under another name then overlaps it. Make the test independent of which partitions exist:
      // create the previous slot's partition only when none covers that range (the overlap error 42P17 means one does), and drop only what this run
      // created. The old read goes into a partition of its own in the year 2000, which no slot of the server can overlap and which is older than any window.
      const pprevBefore = (await db.pool.query("select to_regclass('readlog.entries_pprev') is not null as present")).rows[0].present as boolean;
      if (!pprevBefore) {
        await db.pool.query(
          `do $$ declare slot timestamptz := to_timestamp(floor(extract(epoch from now()) / 1800) * 1800);
           begin
             begin execute format('create table readlog.entries_pprev partition of readlog.entries for values from (%L) to (%L)', slot - interval '30 minutes', slot);
             exception when sqlstate '42P17' then null; end;
           end $$`,
        );
        createdPprev = (await db.pool.query("select to_regclass('readlog.entries_pprev') is not null as present")).rows[0].present as boolean;
      }
      await db.pool.query("create table readlog.entries_ptest partition of readlog.entries for values from ('2000-01-01T00:00:00Z') to ('2000-01-02T00:00:00Z')");
      await db.pool.query(
        "insert into readlog.entries (person_handle, version_id, recorded_scope_id, read_at) values ($1, $2, $3, '2000-01-01T12:00:00Z')",
        [w.bob, old, w.scopes.org],
      );
      await read(w.bob, fresh, w.scopes.org);
      const rows = await asRequest("bob", true, (c) => snap(c, "bob"));
      expect(rows.map((r) => r.versionId)).toEqual([fresh]);
    } finally {
      await db.pool.query("update read_log_state set window_seconds = 28800");
      await db.pool.query("drop table if exists readlog.entries_ptest");
      if (createdPprev) await db.pool.query("drop table if exists readlog.entries_pprev");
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
    // As the server stores it: a private note's rows are its whole effective set, closure included, so `inner`'s own source is there too and `inner`
    // needs no expansion of its own (it is covered by `outer`). A second note that nothing covers is expanded on its own.
    await source(outer, s2, w.scopes.fin, "observed");
    const lone = await raw({ scope: w.scopes.priv.alice, kind: "private", writer: w.alice });
    const s3 = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    await source(lone, s3, w.scopes.org, "observed");
    await read(w.alice, lone, w.scopes.priv.alice);
    const rows = await asRequest("alice", true, (c) => snap(c, "alice", [{ versionId: outer, recordedScopeId: w.scopes.priv.alice }]));
    const m = byId(rows);
    expect(m[s3]).toMatchObject({ kind: "observed", recordedScopeId: w.scopes.org });
    expect(m[outer]).toMatchObject({ kind: "declared", viaVersionId: null });
    expect(m[s1]).toMatchObject({ kind: "observed", recordedScopeId: w.scopes.org });
    expect(m[inner]).toMatchObject({ kind: "observed", recordedScopeId: w.scopes.priv.alice });
    expect(m[s2]).toMatchObject({ kind: "observed", recordedScopeId: w.scopes.fin });
  });

  // REQ-SEC-070 item 5: one row and one kind for each source; declared before observed, observed before `request`, wherever the entry comes from.
  it("a `request` entry keeps its kind, also through the writer's own private version, unless the source is declared or observed too", async () => {
    const [onlyLog, onlyNote, alsoDeclared, noteObserved, logRead] = [mintId(ID_PREFIXES.version), mintId(ID_PREFIXES.version), mintId(ID_PREFIXES.version), mintId(ID_PREFIXES.version), mintId(ID_PREFIXES.version)] as const;
    const note = await raw({ scope: w.scopes.priv.alice, kind: "private", writer: w.alice });
    await source(note, onlyNote, w.scopes.other, "request");
    await source(note, noteObserved, w.scopes.fin, "observed");
    await source(note, logRead, w.scopes.fin, "request");
    await read(w.alice, note, w.scopes.priv.alice);
    for (const v of [onlyLog, alsoDeclared, noteObserved]) await read(w.alice, v, w.scopes.fin, "request");
    await read(w.alice, logRead, w.scopes.fin);
    const rows = await asRequest("alice", true, (c) => snap(c, "alice", [{ versionId: alsoDeclared, recordedScopeId: w.scopes.fin }]));
    expect(Object.fromEntries(rows.map((r) => [r.versionId, `${r.kind} ${r.recordedScopeId}`]))).toEqual({
      [note]: `observed ${w.scopes.priv.alice}`,
      [onlyLog]: `request ${w.scopes.fin}`,
      [onlyNote]: `request ${w.scopes.other}`,
      [alsoDeclared]: `declared ${w.scopes.fin}`,
      [noteObserved]: `observed ${w.scopes.fin}`,
      [logRead]: `observed ${w.scopes.fin}`,
    });
    expect(rows).toHaveLength(6);
  });

  // REQ-SEC-084 items 2 and 3; the two scopes `sc_x` and `sc_y` stand for groups that are gone.
  it("a title seen in a list is no source; its scope is kept, also through the writer's own private notes, and not one the source set already holds", async () => {
    const [title, both, opened, behind] = [mintId(ID_PREFIXES.version), mintId(ID_PREFIXES.version), mintId(ID_PREFIXES.version), mintId(ID_PREFIXES.version)] as const;
    const member = await raw({ scope: w.scopes.priv.alice, kind: "private", writer: w.alice }); // a source: its listed scopes come along (c)
    const listedNote = await raw({ scope: w.scopes.priv.alice, kind: "private", writer: w.alice }); // only its title seen: its sources and listed scopes (b)
    const foreign = await raw({ scope: w.scopes.priv.bob, kind: "private", writer: w.bob });
    const keep = async (v: string, ...scopes: string[]) => {
      for (const s of scopes) await db.pool.query("insert into version_listed_scopes (version_id, scope_id) values ($1, $2)", [v, s]);
    };
    await keep(member, "sc_x");
    await keep(foreign, "sc_never");
    await source(listedNote, behind, "sc_y", "observed");
    await source(listedNote, opened, w.scopes.org, "observed");
    await read(w.alice, title, w.scopes.other, "listed"); // (a)
    await read(w.alice, title, w.scopes.org, "listed");
    await read(w.alice, listedNote, w.scopes.priv.alice, "listed");
    await read(w.alice, foreign, w.scopes.priv.bob, "listed");
    await read(w.alice, member, w.scopes.priv.alice);
    await read(w.alice, both, w.scopes.fin); // read, then listed: it stays a source, and its scope is not a listed one
    await read(w.alice, both, w.scopes.fin, "listed");
    // An agent that may not read private notes changes nothing.
    for (const privateReadable of [true, false]) {
      const [rows, listed] = await asRequest("alice", privateReadable, async (c) => {
        const snapshot = await snap(c, "alice");
        return [snapshot, await listedScopesForWrite(c, { person: w.alice, privateScopeId: w.scopes.priv.alice, snapshot })] as const;
      });
      expect(rows.map((r) => `${r.versionId} ${r.kind}`).sort()).toEqual([`${both} observed`, `${member} observed`].sort());
      expect(listed).toEqual([w.scopes.other, w.scopes.priv.bob, "sc_x", "sc_y"].sort());
    }
    // Stored by the writer alone, and seen by nobody who cannot see the version.
    const asWriter = (who: "alice" | "bob", v: string) => asRequest(who, true, async (c) => {
      await insertListedScopes(c, v, ["sc_new"]);
      return (await c.query("select scope_id from version_listed_scopes where version_id = $1", [v])).rowCount;
    });
    expect(await asWriter("alice", listedNote)).toBe(1);
    await expect(asWriter("bob", listedNote)).rejects.toThrow(/row-level security/);
    expect(await asRequest("bob", true, async (c) => (await c.query("select 1 from version_listed_scopes where version_id = $1", [member])).rowCount)).toBe(0);
    // The window (REQ-SEC-035): a title seen before it is forgotten, what an own note kept of it is not.
    await db.pool.query("delete from readlog.entries");
    await read(w.alice, member, w.scopes.priv.alice);
    expect(await asRequest("alice", true, async (c) => listedScopesForWrite(c, { person: w.alice, privateScopeId: w.scopes.priv.alice, snapshot: await snap(c, "alice") }))).toEqual(["sc_x"]);
  });

  // REQ-SEC-084: a title does not open the sources of a version the person never read (migration 0012).
  it("a `listed` entry hands out no source rows; a `read` entry does", async () => {
    const theirs = await raw({ scope: w.scopes.other, kind: "group", writer: w.bob });
    await source(theirs, mintId(ID_PREFIXES.version), w.scopes.fin, "observed");
    const rows = () => asRequest("alice", true, async (c) => (await c.query("select 1 from witan_source_rows($1::text[])", [[theirs]])).rowCount);
    await read(w.alice, theirs, w.scopes.other, "listed");
    expect(await rows()).toBe(0);
    await read(w.alice, theirs, w.scopes.other);
    expect(await rows()).toBe(1);
  });

  // REQ-SEC-070 item 5, 059: the kinds are compared for each recorded scope apart.
  it("a version recorded under two scopes keeps an entry for each, declared, observed or in the chain; two reads alone keep the newest", async () => {
    const [seen, cited, moved, member_] = [mintId(ID_PREFIXES.version), mintId(ID_PREFIXES.version), mintId(ID_PREFIXES.version), await raw({ scope: w.scopes.org, kind: "org", writer: w.bob })] as const;
    await source(member_, seen, w.scopes.fin, "observed");
    await source(member_, seen, w.scopes.other, "request");
    await read(w.alice, member_, w.scopes.org);
    await read(w.alice, cited, w.scopes.other, "request");
    await read(w.alice, moved, w.scopes.fin);
    await read(w.alice, moved, w.scopes.other);
    const rows = await asRequest("alice", true, (c) => snap(c, "alice", [{ versionId: cited, recordedScopeId: w.scopes.fin }]));
    const of = (v: string) => rows.filter((r) => r.versionId === v).map((r) => `${r.recordedScopeId} ${r.kind} ${r.viaVersionId ?? ""}`.trim()).sort();
    expect(of(seen)).toEqual([`${w.scopes.fin} chain ${member_}`, `${w.scopes.other} chain ${member_}`].sort());
    expect(of(cited)).toEqual([`${w.scopes.fin} declared`, `${w.scopes.other} request`].sort());
    expect(of(moved)).toEqual([`${w.scopes.other} observed`]);
    // Once the member is removed, a later proposal asks both scopes (REQ-SEC-059).
    await db.pool.query("update item_versions set status = 'withheld' where id = $1", [member_]);
    const chain = rows.filter((r) => r.versionId === member_ || r.viaVersionId === member_);
    expect(await asRequest("alice", true, (c) => requirementScopes(c, { rows: chain, listed: [], targetScopeId: w.scopes.org, ownPrivateScopeId: w.scopes.priv.alice }))).toEqual([w.scopes.fin, w.scopes.other].sort());
  });

  // REQ-SEC-050, 070 item 5: every row of every private note comes along under its own scope, whichever note is newer.
  it("private notes hand on every recorded scope of a version, as declared when this note declares it, and as a request only when nothing else has that scope", async () => {
    const [x, y, z] = [mintId(ID_PREFIXES.version), mintId(ID_PREFIXES.version), mintId(ID_PREFIXES.version)] as const;
    const notes = [await raw({ scope: w.scopes.priv.alice, kind: "private", writer: w.alice }), await raw({ scope: w.scopes.priv.alice, kind: "private", writer: w.alice })] as const;
    const of = async () => {
      const rows = await asRequest("alice", true, (c) => snap(c, "alice", [{ versionId: y, recordedScopeId: w.scopes.org }]));
      return rows.filter((r) => r.viaVersionId === null && !notes.includes(r.versionId)).map((r) => `${r.versionId} ${r.recordedScopeId} ${r.kind}`).sort();
    };
    for (const n of notes) await read(w.alice, n, w.scopes.priv.alice);
    for (const [one, two] of [notes, [...notes].reverse() as [string, string]]) {
      await db.pool.query("delete from version_sources where version_id = any($1::text[])", [notes]);
      await source(one, x, w.scopes.fin, "observed");
      await source(one, y, w.scopes.other, "declared");
      await source(one, z, w.scopes.fin, "request");
      await source(two, x, w.scopes.priv.alice, "observed");
      await source(two, x, w.scopes.other, "observed");
      await source(two, z, w.scopes.fin, "observed");
      await source(two, z, w.scopes.other, "request");
      expect(await of()).toEqual(
        [
          `${x} ${w.scopes.fin} observed`, `${x} ${w.scopes.other} observed`, `${x} ${w.scopes.priv.alice} observed`,
          `${y} ${w.scopes.org} declared`, `${y} ${w.scopes.other} declared`,
          `${z} ${w.scopes.fin} observed`, `${z} ${w.scopes.other} request`,
        ].sort(),
      );
    }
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
    const mid = mintId(ID_PREFIXES.version);
    await db.pool.query(
      "insert into version_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind) select $1, a, $2, $4, 'chain' from unnest($3::text[]) a",
      [s, w.scopes.fin, ancestors, mid],
    );
    await read(w.carol, s, w.scopes.org);
    const rows = await asRequest("carol", true, (c) => snap(c, "carol"));
    for (const a of ancestors) expect(byId(rows)[a]).toMatchObject({ kind: "chain", viaVersionId: mid });
    expect(rows.filter((r) => r.kind === "chain").length).toBeGreaterThanOrEqual(400);
  });

  // B-T5-1 (REQ-SEC-059): the chain keeps one row per edge. The removed-source walk follows the edge of the removed member, so an ancestor reached
  // through two members needs both edges: with one, whichever survived would leave the other member's walk with nothing to check.
  it("keeps both edges of a diamond: F reached through X and through Y is stored as F via X and F via Y", async () => {
    const f = mintId(ID_PREFIXES.version);
    const x = await raw({ scope: w.scopes.fin, kind: "group", writer: w.carol });
    const y = await raw({ scope: w.scopes.fin, kind: "group", writer: w.carol });
    await source(x, f, w.scopes.fin, "declared");
    await source(y, f, w.scopes.fin, "declared");
    const rows = await asRequest("carol", true, (c) =>
      snap(c, "carol", [
        { versionId: x, recordedScopeId: w.scopes.fin },
        { versionId: y, recordedScopeId: w.scopes.fin },
      ]),
    );
    expect(rows.filter((r) => r.versionId === f)).toEqual(
      [x, y].sort().map((via) => ({ versionId: f, recordedScopeId: w.scopes.fin, viaVersionId: via, kind: "chain" })),
    );
  });

  // REQ-SEC-059 as ruled on 2026-12-03 (Kai's option 2, a): a source that is already in the effective set with the same recorded scope is a starting
  // point of the walk, so the chain does not repeat it as an edge. (Before the ruling it kept both rows.)
  it("records a source that is also reached through a member as its direct row only", async () => {
    const a = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    const b = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    await source(a, b, w.scopes.org, "declared");
    await read(w.carol, a, w.scopes.org);
    await read(w.carol, b, w.scopes.org);
    const rows = await asRequest("carol", true, (c) => snap(c, "carol"));
    expect(rows.filter((r) => r.versionId === b)).toEqual([{ versionId: b, recordedScopeId: w.scopes.org, viaVersionId: null, kind: "observed" }]);
  });

  it("keeps the chain edge of a source that is in the effective set under another recorded scope", async () => {
    const a = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    const b = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    await source(a, b, w.scopes.fin, "declared"); // a recorded b in G-fin, where it was then
    await read(w.carol, a, w.scopes.org);
    await read(w.carol, b, w.scopes.org);
    const rows = await asRequest("carol", true, (c) => snap(c, "carol"));
    expect(rows.filter((r) => r.versionId === b)).toEqual([
      { versionId: b, recordedScopeId: w.scopes.org, viaVersionId: null, kind: "observed" },
      { versionId: b, recordedScopeId: w.scopes.fin, viaVersionId: a, kind: "chain" },
    ]);
  });

  it("stores one row per distinct edge, not per path: a wide diamond stays bounded by the edges of the ancestor graph", async () => {
    const ancestor = mintId(ID_PREFIXES.version);
    const mids = Array.from({ length: 20 }, () => mintId(ID_PREFIXES.version));
    const r = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    const t = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    // Both members carry the same 20 chain edges `ancestor via mid_i`: 40 paths, 20 distinct edges.
    for (const m of [r, t]) {
      await db.pool.query(
        "insert into version_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind) select $1, $2, $3, v, 'chain' from unnest($4::text[]) v",
        [m, ancestor, w.scopes.fin, mids],
      );
    }
    await read(w.carol, r, w.scopes.org);
    await read(w.carol, t, w.scopes.org);
    const rows = await asRequest("carol", true, (c) => snap(c, "carol"));
    const edges = rows.filter((x) => x.versionId === ancestor);
    expect(edges.map((e) => e.viaVersionId)).toEqual([...mids].sort());
    expect(rows).toHaveLength(2 + 20);
  });

  it("the database refuses a duplicate edge, a direct row with a via and a chain row without one", async () => {
    const v = await raw({ scope: w.scopes.org, kind: "org", writer: w.carol });
    const src = mintId(ID_PREFIXES.version);
    await source(v, src, w.scopes.org, "declared");
    await expect(source(v, src, w.scopes.org, "observed")).rejects.toThrow(/version_sources_edge/);
    await source(v, src, w.scopes.org, "chain", v);
    await expect(source(v, src, w.scopes.org, "chain", v)).rejects.toThrow(/version_sources_edge/);
    await expect(source(v, mintId(ID_PREFIXES.version), w.scopes.org, "declared", v)).rejects.toThrow(/check/);
    await expect(source(v, mintId(ID_PREFIXES.version), w.scopes.org, "chain")).rejects.toThrow(/check/);
  });
});
