// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createInProgress, type InProgress } from "../../src/audit/in-progress.js";
import { rlsSettingsOf } from "../../src/authz/context.js";
import { createTransitionPool } from "../../src/db/pool.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { eraseResumer, eraseVersion, type EraseDeps, type EraseResult } from "../../src/items/erase.js";
import { createPartition, slotStart } from "../../src/test-seam/clock-jump.js";
import { NOT_FOUND, type ToolOutcome } from "../../src/tools/result.js";
import { formFields, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";

// T7 in a private scope (REQ-ERA-001 to 003, 010, 011, REQ-CRYPT-054, REQ-SEC-051, 070 item 7, REQ-AUD-020): the change itself, what goes back with it, what
// readers keep, and a stop between its steps. What the tool answers to whom is in `test/tools/delete.test.ts`.
describe("erase (T7)", () => {
  let a: ApprovalEnv;
  let floor = 0;
  beforeAll(async () => {
    a = await startApprovalEnv();
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    a.e.transitionStep.current = undefined;
    await a.e.reset();
    await pool().query("truncate actions_in_progress, item_numbers");
    await a.e.kr.query("truncate erasure_log");
    floor = (await pool().query<{ n: number }>("select coalesce(max(seq), 0)::int as n from audit_records")).rows[0]?.n ?? 0;
  });

  const pool = () => a.e.k.db.pool;
  const w = () => a.e.w;
  const fin = () => w().scopes.fin;
  const org = () => w().scopes.org;
  const ok = (o: ToolOutcome) => expect(o.isError, JSON.stringify(o.structured)).toBe(false);
  const get = (id: string, person: string) => a.e.call("brain_get", { item_id: id }, { person });
  const deps = (over: Partial<EraseDeps> = {}): EraseDeps => {
    const d = a.e.depsFor();
    return { keys: d.keys, ring: d.ring, transition: d.transition as NonNullable<typeof d.transition>, clock: d.clock, audit: a.audit.audit, ...over };
  };
  async function erase(id: string, person = w().alice, over: Partial<EraseDeps> = {}): Promise<EraseResult> {
    const ctx = await a.e.ctxFor(person);
    await ctx.abort();
    return eraseVersion(deps(over), { versionId: id, caller: ctx });
  }
  const priv = (writer: "alice" | "bob" | "carol" = "alice", title = "A private note") => a.e.put({ scope: w().scopes.priv[writer], kind: "private", status: "private", writer: w()[writer], title, content: "The secret text" });
  const rowOf = async (id: string) => (await pool().query("select * from item_versions where id = $1", [id])).rows[0];
  const dekOf = async (id: string) => (await rowOf(id)).dek_id as string;
  const wrapsOf = async (dek: string) => (await a.e.kr.query("select wrap_id from item_data_keys where dek_id = $1", [dek])).rows.length;
  const log = async () => (await a.e.kr.query("select entry::int, kind, version_id, dek_id, action_id from erasure_log order by entry")).rows;
  const audited = async () => (await pool().query("select action, action_id, actor_kind, refs, attrs from audit_records where seq > $1 order by seq", [floor])).rows;
  const running = async () => (await pool().query("select action_id, kind, state from actions_in_progress")).rows;
  const readsOf = async (person: string) =>
    (await pool().query("select version_id as id, recorded_scope_id as scope, kind from readlog.entries where person_handle = $1 order by version_id, kind", [person])).rows;
  /** A read of the past, as the read log holds it. */
  async function didRead(person: string, id: string, scope: string, minutesAgo = 0) {
    const at = new Date(Date.now() - minutesAgo * 60_000);
    await createPartition(pool(), slotStart(at));
    await pool().query("insert into readlog.entries (person_handle, version_id, recorded_scope_id, read_at) values ($1, $2, $3, $4)", [person, id, scope, at]);
  }
  const resumeAll = async (): Promise<InProgress> => {
    const ip = createInProgress({ pool: a.e.k.db.app, log: (m) => a.logs.push(m) });
    ip.registerResumer("version.delete", eraseResumer({ pool: a.e.k.db.app, ring: a.e.ring, clock: a.e.k.clock, keys: a.e.k.keys }));
    await ip.resumeAll();
    return ip;
  };

  it.each(["private", "pending", "superseded"] as const)("a %s version becomes a tombstone without content, and its data key is destroyed", async (status) => {
    const id = status === "pending" ? await a.proposal({ requires: [w().scopes.other], external: [{ uri: "https://example.org/x" }] }) : await priv();
    if (status === "superseded") await pool().query("update item_versions set status = 'superseded', superseded_at = now() where id = $1", [id]);
    const before = await rowOf(id);
    expect(await wrapsOf(before.dek_id)).toBeGreaterThan(0);

    expect(await erase(id)).toEqual({ kind: "erased" });

    const row = await rowOf(id);
    const kept = Object.fromEntries(Object.entries(row).filter(([, v]) => v !== null));
    expect(kept).toEqual({
      id,
      item_id: before.item_id,
      org_id: before.org_id,
      scope_id: w().scopes.priv.alice,
      scope_kind: "private",
      status: "erased",
      writer_handle: w().alice,
      created_at: before.created_at,
      ...(before.superseded_at ? { superseded_at: before.superseded_at } : {}),
      erased_at: expect.any(Date),
      erase_action_id: expect.any(String),
    });
    expect(await wrapsOf(before.dek_id)).toBe(0);
    expect(await log()).toEqual([{ entry: 1, kind: "version", version_id: id, dek_id: before.dek_id, action_id: row.erase_action_id }]);
    expect(await audited()).toMatchObject([{ action: "version.delete", action_id: row.erase_action_id, refs: expect.arrayContaining([["version", id, "deleted"]]) }]);
    expect(await running()).toEqual([{ action_id: row.erase_action_id, kind: "version.delete", state: "complete" }]);
    expect((await pool().query("select event, actor_handle, agent_client_id as agent, channel from version_events where version_id = $1", [id])).rows).toEqual([{ event: "delete", actor_handle: w().alice, agent: "ag-all", channel: "mcp" }]);
    expect(await get(id, w().alice)).toEqual(NOT_FOUND);
    expect(await erase(id)).toEqual({ kind: "hidden" });
  });

  // REQ-ERA-002: a table that names a version needs a decision here; a new one fails this test until it has one. (`read_audit` names it too, but only sealed: its
  // records go after 90 days.)
  const CLEARED = ["public.declassifications", "public.proposals", "public.version_citations", "public.version_sources", "search.entries"];
  const KEPT: Record<string, string> = {
    "public.actions_in_progress": "names the action, not the version",
    "public.audit_records": "the audit log names it by ID (REQ-AUD-010)",
    "public.directory_upgrade": "names the action of the upgrade",
    "public.item_numbers": "names the note and a number, so that a number is not used again",
    "public.item_versions": "the tombstone",
    "public.version_events": "events by handle (REQ-ERA-010)",
    "readlog.entries": "the ID, until the window ends",
  };
  it("every table that names a version has a decision, and an erased one is left only where that decision keeps it", async () => {
    const named = await pool().query<{ t: string }>(
      `select distinct c.table_schema || '.' || c.table_name as t
         from information_schema.columns c join information_schema.tables x using (table_schema, table_name)
        where x.table_type = 'BASE TABLE' and c.table_schema not in ('pg_catalog', 'information_schema') and c.table_name !~ '^entries_'
          and (c.column_name ~ 'version_id|^supersedes$|^item_id$|^refs$|action_id' or exists (
            select 1 from pg_constraint k where k.contype = 'f' and k.confrelid = 'item_versions'::regclass and k.conrelid = format('%I.%I', c.table_schema, c.table_name)::regclass))
        order by 1`,
    );
    expect(named.rows.map((r) => r.t)).toEqual([...CLEARED, ...Object.keys(KEPT)].sort());

    const id = await a.proposal({ requires: [w().scopes.other], external: [{ uri: "https://example.org/x" }] });
    await a.e.source(id, "iv_gone", "observed", fin());
    await a.e.cite(id, [await priv("alice", "cited")]).catch(() => undefined);
    ok(await get(id, w().alice));
    const holds = async () => {
      const out: string[] = [];
      const all = await pool().query<{ t: string }>("select format('%I.%I', schemaname, tablename) as t from pg_tables where schemaname not in ('pg_catalog', 'information_schema') and tablename !~ '^entries_' order by 1");
      for (const { t } of all.rows) if ((await pool().query(`select 1 from ${t} x where x::text like '%' || $1 || '%' limit 1`, [id])).rows.length > 0) out.push(t);
      return out;
    };
    expect(await holds()).toEqual(expect.arrayContaining(CLEARED));
    expect(await erase(id)).toEqual({ kind: "erased" });
    const left = await holds();
    expect(left.filter((t) => !(t in KEPT))).toEqual([]);
    expect(left).toContain("public.item_versions");
  });

  it("changes nothing for another person's version, a published one, or an unknown ID", async () => {
    const bobs = await priv("bob");
    const pendingOfBob = await a.proposal({ writer: w().bob });
    const shared = await a.e.put({ scope: fin(), kind: "group", writer: w().alice, title: "Published by alice", content: "c" });
    for (const id of [bobs, pendingOfBob, shared, "iv_unknown"]) {
      const before = await rowOf(id);
      expect(await erase(id)).toEqual({ kind: "hidden" });
      expect(await erase(id, w().carol)).toEqual({ kind: "hidden" });
      expect(await rowOf(id)).toEqual(before);
    }
    expect([await audited(), await running(), await log()]).toEqual([[], [], []]);
  });

  it("the database functions act for the writer only, and only with the private scope readable (both principals)", async () => {
    const id = await priv();
    const p = createTransitionPool(runtimeConfig(a.e.k.db.cfg));
    const as = async (person: string, ownScope: string, privateReadable = true): Promise<boolean> => {
      const c: PoolClient = await p.connect();
      try {
        await c.query("begin");
        for (const [k, v] of Object.entries(rlsSettingsOf({ person, ownScope, readScopes: [fin()], privateReadable, stewardScopes: [fin()] }))) await c.query("select set_config($1, $2, true)", [k, v]);
        return (await c.query<{ ok: boolean }>("select witan_erase_version($1, now(), 'act_x', 'mcp', 'ag-all') as ok", [id])).rows[0]?.ok as boolean;
      } finally {
        await c.query("rollback");
        c.release();
      }
    };
    try {
      expect(await as(w().carol, w().scopes.priv.carol)).toBe(false);
      expect(await as(w().carol, w().scopes.priv.alice)).toBe(false);
      expect(await as(w().alice, w().scopes.priv.alice, false)).toBe(false);
      expect(await as(w().alice, w().scopes.priv.alice)).toBe(true);
    } finally {
      await p.end();
    }
  });

  it("a waiting version of another writer that was built on it goes back to its writer; the writer's own waits on, and a published one stays (REQ-SEC-051)", async () => {
    const p2 = await a.proposal({ writer: w().bob, title: "P2 from bob" });
    const z7 = await a.proposal({ writer: w().carol, target: org(), kind: "org", title: "Z7 from carol" });
    await a.e.source(z7, p2, "observed", fin());
    const own = await a.proposal({ writer: w().bob, title: "bob's own" });
    await a.e.source(own, p2, "observed", fin());
    const shared = await a.e.put({ scope: fin(), kind: "group", writer: w().carol, title: "Published", content: "c" });
    await a.e.source(shared, p2, "observed", fin());
    expect(await erase(p2, w().bob)).toEqual({ kind: "erased" });
    expect(await a.stateOf(z7)).toMatchObject({ status: "private", target_scope_id: null });
    expect((await a.stateOf(own)).status).toBe("pending");
    expect((await a.stateOf(shared)).status).toBe("published");
    const records = await audited();
    expect(records.map((r) => [r.action, r.actor_kind])).toEqual([["version.delete", "person"], ["version.system_reject", "system"]]);
    expect(new Set(records.map((r) => r.action_id)).size).toBe(1);
    ok(await get(z7, w().carol));
  });

  it("a waiting version of another writer whose own key wraps are damaged goes back too, and does not hold the erase up (TC-CRYPT-042 (b))", async () => {
    const p2 = await a.proposal({ writer: w().bob });
    const z7 = await a.proposal({ writer: w().carol, target: org(), kind: "org" });
    await a.e.source(z7, p2, "observed", fin());
    const dek = await dekOf(z7);
    await a.e.kr.query("update item_data_keys set wrapped = set_byte(wrapped, 20, get_byte(wrapped, 20) # 1) where dek_id = $1", [dek]);
    expect(await erase(p2, w().bob)).toEqual({ kind: "erased" });
    expect((await a.stateOf(z7)).status).toBe("private");
    expect(await wrapsOf(dek)).toBe(1);
  });

  it("the number of an erased version is not used again (REQ-ITEM-022)", async () => {
    const one = await a.proposal();
    const carol = await a.browserFor(w().carol);
    const confirm = async (id: string) => carol.req("POST", `/approvals/${id}/confirm`, formFields((await carol.req("GET", `/approvals/${id}`)).body, `/approvals/${id}/confirm`));
    await confirm(one);
    const { item_id, version_number } = await rowOf(one);
    expect(version_number).toBe(1);
    expect((await pool().query("select * from item_numbers")).rows).toEqual([{ item_id, scope_id: fin(), last_number: 1 }]);
    // As S5-2 will leave it: the only version of the note in the scope is a tombstone.
    await pool().query("update item_versions set status = 'erased', body = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, version_number = null, approver_handle = null, erased_at = now(), erase_action_id = 'act_x' where id = $1", [one]);
    const two = await a.proposal();
    await pool().query("update item_versions set item_id = $2 where id = $1", [two, item_id]);
    await confirm(two);
    expect((await rowOf(two)).version_number).toBe(2);
  });

  describe("what readers keep of it (REQ-SEC-070 item 7)", () => {
    it("(a) its owner has every direct source, under its recorded scope and kind, at the time of their newest read", async () => {
      const id = await priv();
      await a.e.source(id, "iv_observed", "observed", fin());
      await a.e.source(id, "iv_request", "request", w().scopes.other);
      await didRead(w().alice, id, w().scopes.priv.alice, 120);
      await didRead(w().alice, id, w().scopes.priv.alice, 60);
      expect(await erase(id)).toEqual({ kind: "erased" });
      const added = (await readsOf(w().alice)).filter((r) => r.id !== id);
      expect(added).toEqual([
        { id: "iv_observed", scope: fin(), kind: "read" },
        { id: "iv_request", scope: w().scopes.other, kind: "read" }, // (b): it is a removed version too
        { id: "iv_request", scope: w().scopes.other, kind: "request" },
      ]);
      const ages = await pool().query<{ m: number }>("select round(extract(epoch from now() - read_at) / 60)::int as m from readlog.entries where version_id like 'iv_%ed' or version_id = 'iv_request'");
      expect(new Set(ages.rows.map((r) => r.m))).toEqual(new Set([60]));
    });

    it("(b) another reader has the removed versions behind it, also through a removed link, and none that still exists or that a private scope recorded", async () => {
      const live = await a.e.put({ scope: fin(), kind: "group", writer: w().carol, title: "Live", content: "c" });
      const id = await a.proposal();
      await a.e.source(id, live, "observed", fin());
      await a.e.source(id, "iv_removed", "observed", w().scopes.other);
      await a.e.source(id, "iv_behind", "chain", org(), "iv_removed");
      await a.e.source(id, "iv_behind_live", "chain", org(), live);
      await a.e.source(id, "iv_own_draft", "observed", w().scopes.priv.alice);
      await didRead(w().carol, id, fin());
      await didRead(w().bob, id, fin(), 30 * 24 * 60); // outside the window
      expect(await erase(id)).toEqual({ kind: "erased" });
      expect((await readsOf(w().carol)).filter((r) => r.id !== id)).toEqual([
        { id: "iv_behind", scope: org(), kind: "read" },
        { id: "iv_removed", scope: w().scopes.other, kind: "read" },
      ]);
      expect((await readsOf(w().bob)).filter((r) => r.id !== id)).toEqual([]);
      expect((await readsOf(w().alice)).filter((r) => r.id !== id)).toEqual([]); // she never read it: nothing was given to her
    });

    it("when they cannot be recorded nothing changes", async () => {
      const id = await priv();
      await a.e.source(id, "iv_observed", "observed", fin());
      await didRead(w().alice, id, w().scopes.priv.alice);
      const before = await rowOf(id);
      await pool().query("alter table readlog.entries add constraint no_more check (version_id <> 'iv_observed') not valid");
      try {
        await expect(erase(id)).rejects.toThrow();
      } finally {
        await pool().query("alter table readlog.entries drop constraint no_more");
      }
      expect(await rowOf(id)).toEqual(before);
      expect(await wrapsOf(before.dek_id)).toBeGreaterThan(0);
      ok(await get(id, w().alice));
    });

    it("a read that has recorded holds the erase until it ends, and is then covered; one that records after the erase gets nothing, whatever it saw before", async () => {
      const id = await priv();
      await a.e.source(id, "iv_observed", "observed", fin());
      const read = "select witan_hold_reads(array[$1]) as ok";
      const c = await a.e.k.db.app.connect();
      const late = await a.e.k.db.app.connect();
      try {
        await late.query("begin isolation level repeatable read");
        await late.query("select 1 from read_log_state"); // its snapshot is from before the erase
        await c.query("begin isolation level repeatable read");
        await c.query("select set_config('witan.person', $1, true)", [w().alice]);
        await c.query(read, [id]);
        await c.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, $2, $3)", [w().alice, id, w().scopes.priv.alice]);
        const erasing = erase(id);
        for (let i = 0; i < 200 && (await pool().query("select 1 from pg_locks where not granted and locktype = 'advisory'")).rows.length === 0; i++) await new Promise((r) => setTimeout(r, 25));
        expect((await rowOf(id)).status).toBe("private");
        await c.query("commit");
        expect(await erasing).toEqual({ kind: "erased" });
        expect((await readsOf(w().alice)).map((r) => r.id)).toContain("iv_observed");
        await expect(late.query(read, [id])).rejects.toMatchObject({ code: "40001" });
      } finally {
        await late.query("rollback").catch(() => undefined);
        c.release();
        late.release();
      }
      await expect(a.e.k.db.app.query(read, [id])).rejects.toMatchObject({ code: "40001" });
    });
  });

  describe("a stop after the item store committed", () => {
    const down = (): EraseDeps["ring"] => new Proxy(a.e.ring, { get: (t, k) => (k === "eraseDataKey" ? () => Promise.reject(new Error("keyring down")) : (Reflect.get(t, k) as unknown)) });

    it("the version is gone for everybody, and the resumer destroys the key and completes the action once", async () => {
      const id = await priv();
      const dek = await dekOf(id);
      await expect(erase(id, w().alice, { ring: down() })).rejects.toThrow("keyring down");
      expect(await rowOf(id)).toMatchObject({ status: "erased", body: null, dek_id: dek });
      expect(await wrapsOf(dek)).toBeGreaterThan(0);
      expect(await get(id, w().alice)).toEqual(NOT_FOUND);
      expect(await running()).toMatchObject([{ state: "running" }]);
      await resumeAll();
      expect(await wrapsOf(dek)).toBe(0);
      expect(await dekOf(id)).toBeNull();
      expect(await running()).toMatchObject([{ state: "complete" }]);
      await resumeAll();
      expect(await log()).toHaveLength(1);
      expect(await audited()).toHaveLength(1);
    });

    it("the resumer destroys no key for a row that the audit log does not back (#221)", async () => {
      const id = await priv();
      const dek = await dekOf(id);
      await expect(erase(id, w().alice, { ring: down() })).rejects.toThrow("keyring down");
      const other = await priv("bob", "Another note");
      const otherDek = await dekOf(other);
      const action = (await rowOf(id)).erase_action_id as string;
      // Somebody with the item store marks a second version as a part of the action.
      await pool().query("update item_versions set status = 'erased', body = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, erased_at = now(), erase_action_id = $2 where id = $1", [other, action]);
      await resumeAll();
      expect([await wrapsOf(dek), await wrapsOf(otherDek)]).toEqual([expect.any(Number), expect.any(Number)]);
      expect(await wrapsOf(otherDek)).toBeGreaterThan(0);
      expect(await log()).toEqual([]);
      expect(await running()).toMatchObject([{ state: "running" }]);
    });

    it("entries of the erasure log are numbered without gaps, also when erases overlap", async () => {
      const ids = await Promise.all([1, 2, 3, 4].map((n) => priv("alice", `Note ${n}`)));
      for (const r of await Promise.all(ids.map((id) => erase(id)))) expect(r).toEqual({ kind: "erased" });
      expect((await log()).map((e) => e.entry)).toEqual([1, 2, 3, 4]);
    });
  });

  it("an erase and a confirm at once: exactly one applies, and an erase that lost changes nothing", async () => {
    for (const first of ["erase", "confirm"] as const) {
      const id = await a.proposal();
      const carol = await a.browserFor(w().carol);
      const fields = formFields((await carol.req("GET", `/approvals/${id}`)).body, `/approvals/${id}/confirm`);
      const confirm = () => carol.req("POST", `/approvals/${id}/confirm`, fields);
      let reached!: () => void;
      let release!: () => void;
      const at = new Promise<void>((r) => (reached = r));
      const gate = new Promise<void>((r) => (release = r));
      let taken = false;
      a.e.transitionStep.current = async (step) => {
        if (step !== "after_new_wrap" || taken) return;
        taken = true;
        reached();
        await gate;
      };
      const one = first === "erase" ? erase(id) : confirm();
      await at;
      const two = first === "erase" ? confirm() : erase(id);
      for (let i = 0; i < 200 && (await pool().query("select 1 from pg_locks where not granted")).rows.length === 0; i++) await new Promise((r) => setTimeout(r, 25));
      release();
      const [r1, r2] = await Promise.all([one, two]);
      expect(first === "erase" ? r1 : r2).toEqual({ kind: first === "erase" ? "erased" : "hidden" });
      expect((await a.stateOf(id)).status).toBe(first === "erase" ? "erased" : "published");
      if (first === "confirm") ok(await get(id, w().carol));
    }
  });
});
