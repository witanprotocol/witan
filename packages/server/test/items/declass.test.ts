// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { applyRlsSettings } from "../../src/authz/context.js";
import { openProposal, qualifyingStewards, removedSourceWalk, requirementScopes, type SourceFact } from "../../src/items/declass.js";
import type { SnapshotRow } from "../../src/items/provenance.js";
import { storedSources } from "../../src/items/restore.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

const row = (versionId: string, recordedScopeId: string, kind: SnapshotRow["kind"] = "declared", viaVersionId: string | null = null): SnapshotRow => ({ versionId, recordedScopeId, kind, viaVersionId });

// The removed-source walk (REQ-SEC-059): a pure function of the stored snapshot and the facts of its sources.
describe("removedSourceWalk", () => {
  /** A source that can be read: let through by event `letThrough`, and written by event `written`. */
  const passing = (letThrough: bigint | null, written: bigint | null = null): SourceFact => ({ known: true, passes: true, goneFrom: null, goneAt: null, letThrough, written });
  const gone = (goneFrom: string | null = null, written: bigint | null = null): SourceFact => ({ known: true, passes: false, goneFrom, goneAt: null, letThrough: null, written });
  const walk = (rows: SnapshotRow[], facts: Record<string, SourceFact>, restored?: string) => removedSourceWalk(rows, new Map(Object.entries(facts)), restored).map((r) => `${r.versionId} ${r.recordedScopeId}`).sort();

  it("every direct source is checked, and what is behind one that can be read is not met", () => {
    const rows = [row("a", "s1"), row("b", "s2", "observed"), row("c", "s3", "chain", "a")];
    expect(walk(rows, { a: passing(1n), b: passing(1n), c: gone() })).toEqual(["a s1", "b s2"]);
  });
  it("behind a source that does not pass: one that does not pass either is checked and walked behind, one that passes ends the walk", () => {
    const rows = [row("a", "s1"), row("c", "s3", "chain", "a"), row("d", "s4", "chain", "c"), row("e", "s5", "chain", "d")];
    expect(walk(rows, { a: gone(null, 9n), c: passing(1n), d: gone(), e: gone() })).toEqual(["a s1"]);
    expect(walk(rows, { a: gone(null, 9n), c: gone(null, 8n), d: passing(1n), e: gone() })).toEqual(["a s1", "c s3"]);
    expect(walk(rows, { a: gone(), c: gone(), d: gone(), e: gone() })).toEqual(["a s1", "c s3", "d s4", "e s5"]);
  });
  it.each([
    ["before the version it was met through was written", 4n, 5n, false],
    ["after it", 6n, 5n, true],
    ["never, as far as is known", null, 5n, true],
    ["when the other was written is not known", 4n, null, true],
  ] as const)("a source that passes, let through %s", (_when, letThrough, written, asked) => {
    const rows = [row("a", "s1"), row("c", "s3", "chain", "a")];
    expect(walk(rows, { a: gone(null, written), c: passing(letThrough) })).toEqual(asked ? ["a s1", "c s3"] : ["a s1"]);
  });
  // REQ-SEC-059, the walk of a version that is restored: a direct source is asked for by the same order, against the write of that version itself.
  it.each([
    ["a published source is not asked for", 4n, 5n, []],
    ["unless it was let through after the note was written", 6n, 5n, ["a s1"]],
    ["the write event of the note is missing", 4n, null, ["a s1"]],
    ["the source was never let through, as far as is known", null, 5n, ["a s1"]],
  ] as const)("brought back: %s", (_when, letThrough, written, asked) => {
    const rows = [row("a", "s1"), row("c", "s3", "chain", "a")];
    expect(walk(rows, { a: passing(letThrough), c: gone(), h: gone("t", written) }, "h")).toEqual(asked);
    // Behind a source that is gone the order is the one against that source.
    expect(walk([row("z", "s0"), row("a", "s1", "chain", "z")], { z: gone(null, written), a: passing(letThrough), h: gone("t", 1n) }, "h")).toEqual([...asked, "z s0"]);
  });
  it("one that the walk met through two versions is checked when it was let through after one of them", () => {
    const rows = [row("a", "s1"), row("b", "s1"), row("c", "s3", "chain", "a"), row("c", "s3", "chain", "b")];
    for (const [a, b] of [[7n, 5n], [5n, 7n]] as const) expect(walk(rows, { a: gone(null, a), b: gone(null, b), c: passing(6n) })).toEqual(["a s1", "b s1", "c s3"]);
  });
  it("a source is checked under every place recorded for it, and under the place it went from", () => {
    const rows = [row("a", "s1"), row("a", "s2", "observed"), row("b", "mine"), row("c", "s4", "chain", "b"), row("c", "s5", "chain", "x")];
    expect(walk(rows, { a: passing(1n), b: gone("s3"), c: gone("s4") })).toEqual(["a s1", "a s2", "b mine", "b s3", "c s4", "c s5"]);
  });
  it("cycles end, and a long chain is walked to its end", () => {
    expect(walk([row("a", "s1"), row("b", "s2", "chain", "a"), row("a", "s1", "chain", "b")], {})).toEqual(["a s1", "b s2"]);
    const rows = [row("v0", "s0")];
    for (let i = 1; i <= 500; i++) rows.push(row(`v${i}`, `s${i}`, "chain", `v${i - 1}`));
    expect(walk(rows, {})).toHaveLength(501);
  });
});

// REQ-SEC-053: what an answer is given for, with the real walk. Random notes built on random notes, and one hidden note, which is looked at now and then while the others are
// approved, hidden, brought back and deleted. An answer ends when a recorded source left since the last look and is still gone, and for no other reason.
describe("storedSources", () => {
  it("in random graphs a source that leaves always adds an entry, and nothing else adds one", () => {
    interface Made {
      scope: string;
      status: "pending" | "published" | "withheld" | "erased";
      events: Array<[string, bigint]>;
      rows: SnapshotRow[];
    }
    let seed = 7;
    const random = (n: number): number => (seed = (seed * 48271) % 2147483647) % n;
    const seen = { looks: 0, left: 0, missed: 0, forNothing: 0 };
    for (let graph = 0; graph < 60_000; graph++) {
      let clock = 0n;
      const notes = new Map<string, Made>();
      const at = (id: string) => notes.get(id) as Made;
      const gone = (id: string) => ["withheld", "erased"].includes(at(id).status);
      const record = (n: Made, event: string, status: Made["status"]) => {
        n.events.push([event, ++clock]);
        n.status = status;
      };
      /** With the rows that a real write stores: the direct ones, some also recorded in a private place, and all that these name, through what they have it from. */
      const add = (id: string, scope: string, direct: ReadonlySet<string>, status: "pending" | "published") => {
        const rows = [...direct].flatMap((d) => [row(d, at(d).scope, "observed"), ...(random(6) === 0 ? [row(d, "private", "observed")] : [])]);
        for (const d of direct) {
          for (const r of at(d).rows) {
            const via = r.viaVersionId ?? d;
            const there = rows.some((x) => x.versionId === r.versionId && x.recordedScopeId === r.recordedScopeId && (x.kind !== "chain" || x.viaVersionId === via));
            if (r.recordedScopeId !== "private" && !there) rows.push(row(r.versionId, r.recordedScopeId, "chain", via));
          }
        }
        const made: Made = { scope, status, events: [], rows };
        record(made, "write", status);
        if (status === "published") record(made, "approve", status);
        notes.set(id, made);
      };
      const ids = Array.from({ length: 3 + random(5) }, (_, i) => `v${i}`);
      for (const [i, id] of ids.entries()) {
        const direct = new Set(Array.from({ length: i && random(3) }, () => `v${random(i)}`));
        add(id, ["s1", "s2", "s3"][random(3)] as string, direct, random(8) === 0 ? "pending" : "published");
      }
      add("hidden", "org", new Set([ids.at(-1) as string, ...Array.from({ length: random(3) }, () => `v${random(ids.length)}`)]), "published");
      const hidden = at("hidden");
      const sources = [...new Set(hidden.rows.map((r) => r.versionId))];
      const factOf = (id: string): SourceFact => {
        const n = at(id);
        const last = (...events: string[]) => n.events.findLast(([e]) => events.includes(e))?.[1] ?? null;
        const letThrough = last("approve", "restore");
        return {
          known: true,
          passes: n.status === "published" && hidden.rows.every((r) => r.versionId !== id || r.recordedScopeId === n.scope),
          goneFrom: gone(id) ? n.scope : null,
          goneAt: n.events.find(([e, when]) => (e === "withhold" || e === "delete") && when > (letThrough ?? 0n))?.[1] ?? null,
          letThrough,
          written: last("write"),
        };
      };
      const look = () => {
        const facts = new Map([...sources, "hidden"].map((id) => [id, factOf(id)]));
        return storedSources(hidden.rows, facts, removedSourceWalk(hidden.rows, facts, "hidden"));
      };
      const left = new Set<string>();
      let before: string[] | null = null;
      for (let step = 0; step < 14; step++) {
        const id = `v${random(ids.length)}`;
        const n = at(id);
        if (n.status === "pending") record(n, "approve", "published");
        else if (n.status === "withheld" && random(3)) record(n, "restore", "published");
        else if (n.status === "withheld") record(n, "delete", "erased");
        else if (n.status === "published" && random(2)) {
          record(n, "delete", "erased");
          left.add(id);
          for (const [other, built] of notes) {
            if (built.status !== "published" || !built.rows.some((r) => r.versionId === id)) continue;
            record(built, "withhold", "withheld");
            left.add(other);
          }
        }
        // Before the note itself is hidden nobody can answer for it.
        if (hidden.status === "published") left.clear();
        if (hidden.status === "published" || random(3)) continue;
        const now = look();
        if (before) {
          const was = before;
          const stillGone = sources.some((s) => left.has(s) && gone(s));
          const ends = now.some((x) => !was.includes(x));
          seen.looks++;
          if (stillGone) seen.left++;
          if (stillGone && !ends) seen.missed++;
          if (!stillGone && ends) seen.forNothing++;
        }
        before = now;
        left.clear();
      }
    }
    expect(seen).toMatchObject({ missed: 0, forNothing: 0 });
    expect(seen.left).toBeGreaterThan(1000);
    expect(seen.looks).toBeGreaterThan(2 * seen.left);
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
      // Also the place where a source was hidden or deleted, which the snapshot does not name when its writer read it before it was shared.
      const fromFinance = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "withheld", writer: e.w.alice, title: "Mine once", content: "x" });
      expect(await requirementScopes(db(), { rows: [row(fromFinance, e.w.scopes.priv.alice)], listed: [], targetScopeId: e.w.scopes.org, ownPrivateScopeId: e.w.scopes.priv.alice })).toEqual([e.w.scopes.fin]);
    });
    it("a source that is private, waiting, or published in another place, or in only one of two places recorded for it, is looked through", async () => {
      const { org, fin, other, priv } = e.w.scopes;
      const put = (scope: string, kind: "private" | "group" | "org", status: "private" | "pending" | "published" | "superseded") =>
        e.put({ scope, kind, status, writer: e.w.bob, title: "Between", content: "x", ...(status === "pending" ? { target: { id: org, kind: "org" as const } } : {}) });
      const asked = async (between: string) =>
        requirementScopes(db(), { rows: [row(between, org, "observed"), row("iv_gone", other, "chain", between)], listed: [], targetScopeId: org, ownPrivateScopeId: priv.alice });
      for (const between of [await put(priv.bob, "private", "private"), await put(priv.bob, "private", "pending"), await put(priv.bob, "private", "superseded"), await put(fin, "group", "published")]) {
        expect(await asked(between)).toEqual([other]);
      }
      for (const between of [await put(org, "org", "published"), await put(org, "org", "superseded")]) {
        expect(await asked(between)).toEqual([]);
        const rows = [row(between, org, "observed"), row(between, fin, "request"), row("iv_gone", other, "chain", between)];
        expect(await requirementScopes(db(), { rows, listed: [], targetScopeId: org, ownPrivateScopeId: priv.alice })).toEqual([fin, other].sort());
      }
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
    it("with a request among the sources, the place that a direct source was hidden in or deleted from counts too (REQ-SEC-036, 037)", async () => {
      const id = await pending(e.w.scopes.org, "org");
      await open(id, e.w.scopes.org, [e.w.scopes.fin]);
      await db().query("insert into scope_stewards (scope_id, person_id) values ($1, $2)", [e.w.scopes.fin, await personId(e.w.carol)]);
      // Read in Finance, and now in People, where carol is no member.
      const s = await e.put({ scope: e.w.scopes.other, kind: "group", writer: e.w.alice, title: "S", content: "s" });
      await e.source(id, s, "observed", e.w.scopes.fin);
      const as = async (status: string) => {
        await db().query("update item_versions set status = $2 where id = $1", [s, status]);
        return qualifyingStewards(db(), id, e.w.scopes.fin);
      };
      expect(await as("withheld")).toEqual([e.w.carol]);
      const request = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.alice, title: "R", content: "r" });
      await e.source(id, request, "request", e.w.scopes.fin);
      expect(await as("published")).toEqual([e.w.carol]);
      expect(await as("withheld")).toEqual([]);
      await db().query(
        `update item_versions set status = 'erased', body = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, version_number = null,
                supersedes = null, approver_handle = null, erased_at = now(), erase_action_id = 'act_x' where id = $1`,
        [s],
      );
      expect(await qualifyingStewards(db(), id, e.w.scopes.fin)).toEqual([]);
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
