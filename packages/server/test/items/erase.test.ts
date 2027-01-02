// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { createInProgress, type InProgress } from "../../src/audit/in-progress.js";
import { rlsSettingsOf } from "../../src/authz/context.js";
import { createTransitionPool } from "../../src/db/pool.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { listedScopesForWrite } from "../../src/items/listed.js";
import { snapshotForWrite } from "../../src/items/provenance.js";
import { startReadLogMaintenance } from "../../src/items/read-log.js";
import { eraseResumer, eraseVersion, type EraseDeps, type EraseResult } from "../../src/items/erase.js";
import { createPartition, slotStart } from "../../src/test-seam/clock-jump.js";
import { NOT_FOUND, type ToolOutcome } from "../../src/tools/result.js";
import { makeIntegrityReporter } from "../../src/items/integrity.js";
import { formFields, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import { addAgent, addGrant } from "../helpers/authz.js";

// T7 in a private scope (REQ-ERA-001 to 003, 010, 011, REQ-CRYPT-054, REQ-SEC-051, 070 item 7, REQ-AUD-020): the change itself, what goes back with it, what
// readers keep, and a stop between its steps. What the tool answers to whom is in `test/tools/delete.test.ts`.
describe("erase (T7)", () => {
  let a: ApprovalEnv;
  let floor = 0;
  beforeAll(async () => {
    a = await startApprovalEnv();
    await addGrant(pool(), "ag-all", { selector: "private", actions: ["delete"], effect: "allow" });
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    a.e.transitionStep.current = undefined;
    await a.e.reset();
    await pool().query("truncate actions_in_progress, item_numbers");
    await a.e.kr.query("truncate erasure_log");
    await settleAllAlerts();
    await pool().query("delete from integrity_alerts");
    a.logs.length = 0;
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
    return { keys: d.keys, ring: d.ring, transition: d.transition as NonNullable<typeof d.transition>, clock: d.clock, audit: a.audit.audit, directory: d.context.directory, log: (m) => a.logs.push(m), ...over };
  };
  async function erase(id: string, person = w().alice, over: Partial<EraseDeps> = {}, agent?: string): Promise<EraseResult> {
    const ctx = await a.e.ctxFor(person, agent);
    await ctx.abort();
    return eraseVersion(deps(over), { versionId: id, caller: ctx });
  }
  const priv = (writer: "alice" | "bob" | "carol" = "alice", title = "A private note") => a.e.put({ scope: w().scopes.priv[writer], kind: "private", status: "private", writer: w()[writer], title, content: "The secret text" });
  const rowOf = async (id: string) => (await pool().query("select * from item_versions where id = $1", [id])).rows[0];
  const dekOf = async (id: string) => (await rowOf(id)).dek_id as string;
  const wrapsOf = async (dek: string) => (await a.e.kr.query("select wrap_id from item_data_keys where dek_id = $1", [dek])).rows.length;
  const log = async () => (await a.e.kr.query("select entry::int, kind, version_id, dek_id, action_id, scope from erasure_log order by entry")).rows;
  const audited = async () => (await pool().query("select action, action_id, actor_kind, refs, attrs from audit_records where seq > $1 order by seq", [floor])).rows;
  const running = async () => (await pool().query("select action_id, kind, state from actions_in_progress")).rows;
  /** A read of the past, as the read log holds it. */
  async function didRead(person: string, id: string, scope: string, minutesAgo = 0, kind = "read") {
    const at = new Date(Date.now() - minutesAgo * 60_000);
    await createPartition(pool(), slotStart(at));
    await pool().query("insert into readlog.entries (person_handle, version_id, recorded_scope_id, read_at, kind) values ($1, $2, $3, $4, $5)", [person, id, scope, at, kind]);
  }
  const listedIn = (id: string, scope: string) => pool().query("insert into version_listed_scopes (version_id, scope_id) values ($1, $2)", [id, scope]);
  const resumeAll = async (): Promise<InProgress> => {
    const ip = createInProgress({ pool: a.e.k.db.app, log: (m) => a.logs.push(m) });
    ip.registerResumer("version.delete", eraseResumer({ pool: a.e.k.db.app, ring: a.e.ring, clock: a.e.k.clock, keys: a.e.k.keys, report: makeIntegrityReporter({ pool: a.e.k.db.app, ring: a.e.ring, clock: a.e.k.clock }), log: (m) => a.logs.push(m) }));
    await ip.resumeAll();
    return ip;
  };

  /** The integrity alerts there are, and the data key each names for the operator. */
  const alerts = async () => (await settleAllAlerts(), (await pool().query("select kind, operator_ref, occurrences::int as n from integrity_alerts order by operator_ref")).rows);
  const ERASED = { kind: "erased", drafts: 0, sharedRemains: false };

  it.each(["private", "pending", "superseded"] as const)("a %s version becomes a tombstone without content, and its data key is destroyed", async (status) => {
    const id = status === "pending" ? await a.proposal({ requires: [w().scopes.other], external: [{ uri: "https://example.org/x" }] }) : await priv();
    if (status === "superseded") await pool().query("update item_versions set status = 'superseded', superseded_at = now() where id = $1", [id]);
    const before = await rowOf(id);
    expect(await wrapsOf(before.dek_id)).toBeGreaterThan(0);

    expect(await erase(id)).toEqual(ERASED);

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
    expect(await log()).toEqual([{ entry: 1, kind: "version", version_id: id, dek_id: before.dek_id, action_id: row.erase_action_id, scope: "" }]);
    expect(await audited()).toMatchObject([{ action: "version.delete", action_id: row.erase_action_id, refs: expect.arrayContaining([["version", id, "deleted"]]) }]);
    expect(await running()).toEqual([{ action_id: row.erase_action_id, kind: "version.delete", state: "complete" }]);
    expect((await pool().query("select event, actor_handle, agent_client_id as agent, channel from version_events where version_id = $1", [id])).rows).toEqual([{ event: "delete", actor_handle: w().alice, agent: "ag-all", channel: "mcp" }]);
    expect(await get(id, w().alice)).toEqual(NOT_FOUND);
    expect(await erase(id)).toEqual({ kind: "hidden" });
  });

  // REQ-ERA-002: a table that names a version needs a decision here; a new one fails this test until it has one. (`read_audit` names it too, but only sealed: its
  // records go after 90 days.) What it does not find: a table whose column has another name (`root`, `source_id`) and no foreign key, and the keyring, where the
  // erasure log and the wraps name a version by its ID or its data key.
  const CLEARED = ["public.declassifications", "public.proposals", "public.version_citations", "public.version_listed_scopes", "public.version_sources", "search.entries"];
  const KEPT: Record<string, string> = {
    "public.actions_in_progress": "names the action, not the version",
    "public.audit_records": "the audit log names it by ID (REQ-AUD-010)",
    "public.delete_links": "a link ends with the state of its version, so none is left for a tombstone",
    "public.directory_upgrade": "names the action of the upgrade",
    "public.erased_sources": "the copy of its source IDs and listed scopes, for a day (REQ-SEC-070 item 7)",
    "public.item_numbers": "names the note and a number, so that a number is not used again",
    "public.item_versions": "the tombstone",
    "public.restore_confirmations": "goes with the request",
    "public.restore_requests": "a request ends with the state of its version, so none is left for a tombstone",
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
    await listedIn(id, org());
    await a.e.cite(id, [await priv("alice", "cited")]).catch(() => undefined);
    ok(await get(id, w().alice));
    const holds = async () => {
      const out: string[] = [];
      const all = await pool().query<{ t: string }>("select format('%I.%I', schemaname, tablename) as t from pg_tables where schemaname not in ('pg_catalog', 'information_schema') and tablename !~ '^entries_' order by 1");
      for (const { t } of all.rows) if ((await pool().query(`select 1 from ${t} x where x::text like '%' || $1 || '%' limit 1`, [id])).rows.length > 0) out.push(t);
      return out;
    };
    expect(await holds()).toEqual(expect.arrayContaining(CLEARED));
    expect(await erase(id)).toEqual(ERASED);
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
    const as = async (person: string, ownScope: string, privateReadable = true): Promise<number> => {
      const c: PoolClient = await p.connect();
      try {
        await c.query("begin");
        for (const [k, v] of Object.entries(rlsSettingsOf({ person, ownScope, readScopes: [fin()], privateReadable, stewardScopes: [fin()] }))) await c.query("select set_config($1, $2, true)", [k, v]);
        return (await c.query<{ n: number }>("select witan_erase_version($1, now(), 'act_x', 'mcp', 'ag-all') as n", [id])).rows[0]?.n as number;
      } finally {
        await c.query("rollback");
        c.release();
      }
    };
    try {
      expect(await as(w().carol, w().scopes.priv.carol)).toBe(0);
      expect(await as(w().carol, w().scopes.priv.alice)).toBe(0);
      expect(await as(w().alice, w().scopes.priv.alice, false)).toBe(0);
      expect(await as(w().alice, w().scopes.priv.alice)).toBe(1);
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
    expect(await erase(p2, w().bob)).toEqual(ERASED);
    expect(await a.stateOf(z7)).toMatchObject({ status: "private", target_scope_id: null });
    expect((await a.stateOf(own)).status).toBe("pending");
    expect((await a.stateOf(shared)).status).toBe("published");
    const records = await audited();
    expect(records.map((r) => [r.action, r.actor_kind])).toEqual([["version.delete", "person"], ["version.system_reject", "system"]]);
    expect(new Set(records.map((r) => r.action_id)).size).toBe(1);
    ok(await get(z7, w().carol));
  });

  it("a private note that waited once sends nobody's version back when it goes: what was built on it and proposed again waits on (REQ-ERA-011)", async () => {
    const n = await a.proposal({ writer: w().bob, title: "N from bob" });
    const d = await a.proposal({ writer: w().carol, target: org(), kind: "org", title: "D from carol", requires: [fin()] });
    await a.e.source(d, n, "observed", fin());
    // As a withdraw leaves N (and D, which carol then proposed again).
    await pool().query("delete from proposals where version_id = $1", [n]);
    await pool().query("update item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = $1", [n]);
    await pool().query("update declassifications set state = 'confirmed', confirmed_by = $2, confirmed_at = now() where proposal_version_id = $1", [d, w().carol]);
    const confirmations = async () => (await pool().query("select * from declassifications where proposal_version_id = $1", [d])).rows;
    const before = [await a.stateOf(d), await confirmations()];
    expect(await erase(n, w().bob)).toEqual(ERASED);
    expect([await a.stateOf(d), await confirmations()]).toEqual(before);
    expect((await audited()).map((r) => r.action)).toEqual(["version.delete"]);
  });

  it("an agent that is blocked or loses a grant while the delete waits for the row deletes nothing (REQ-AUTHZ-042)", async () => {
    for (const [why, change] of [
      ["blocked", "update agents set status = 'blocked', return_status = 'approved' where client_id = 'ag-late'"],
      ["no delete", "update agent_grants set actions = array_remove(actions, 'delete') where client_id = 'ag-late'"],
      ["no read", "update agent_grants set actions = array_remove(actions, 'read') where client_id = 'ag-late'"],
    ] as const) {
      await addAgent(pool(), w().orgId, "ag-late", "approved");
      await addGrant(pool(), "ag-late", { selector: "private", actions: ["read", "delete"], effect: "allow" });
      const id = await priv();
      const holder = await pool().connect();
      try {
        await holder.query("begin");
        await holder.query("select 1 from item_versions where id = $1 for update", [id]);
        const erasing = erase(id, w().alice, {}, "ag-late");
        for (let i = 0; i < 200 && (await pool().query("select 1 from pg_locks where not granted")).rows.length === 0; i++) await new Promise((r) => setTimeout(r, 25));
        await pool().query(change);
        await holder.query("commit");
        expect(await erasing, why).toEqual({ kind: "hidden" });
        expect((await rowOf(id)).status, why).toBe("private");
      } finally {
        await holder.query("rollback").catch(() => undefined);
        holder.release();
        await pool().query("delete from agent_grants where client_id = 'ag-late'");
        await pool().query("delete from agents where client_id = 'ag-late'");
      }
    }
  });

  describe("the writer's earlier drafts (REQ-TOOL-901)", () => {
    /** A chain of notes of alice, oldest first: each is the predecessor of the next, and only the last is `status`. */
    const chain = async (n: number, status: "private" | "published" = "private"): Promise<string[]> => {
      const ids: string[] = [];
      for (let i = 1; i <= n; i++) {
        const last = i === n;
        const shared = last && status === "published";
        ids.push(await a.e.put({
          scope: shared ? fin() : w().scopes.priv.alice,
          kind: shared ? "group" : "private",
          status: last ? status : "superseded",
          writer: w().alice,
          title: `Draft ${i}`,
          content: `Text ${i}`,
          ...(ids.length > 0 ? { supersedes: ids.at(-1) as string } : {}),
        }));
      }
      return ids;
    };
    const statuses = (ids: string[]) => Promise.all(ids.map(async (id) => (await rowOf(id)).status as string));
    const correction = async (of: string, title: string): Promise<string> => {
      const id = await a.proposal({ title });
      await pool().query("update item_versions set supersedes = $2 where id = $1", [id, of]);
      return id;
    };

    it("(a) all go with the last one, in one action, each with its audit record, its event and its entry in the erasure log", async () => {
      const ids = await chain(3);
      const deks = await Promise.all(ids.map(dekOf));
      expect(await erase(ids[2] as string)).toEqual({ ...ERASED, drafts: 2 });
      const rows = await Promise.all(ids.map(rowOf));
      expect(rows.map((r) => [r.status, r.body, r.dek_id])).toEqual(ids.map(() => ["erased", null, null]));
      expect(new Set(rows.map((r) => r.erase_action_id)).size).toBe(1);
      for (const dek of deks) expect(await wrapsOf(dek)).toBe(0);
      expect((await log()).map((e) => [e.version_id, e.action_id]).sort()).toEqual(ids.map((id) => [id, rows[0]?.erase_action_id]).sort());
      const records = await audited();
      expect(records.map((r) => r.action)).toEqual(ids.map(() => "version.delete"));
      expect(records.map((r) => r.refs.find((x: string[]) => x[2] === "deleted")[1]).sort()).toEqual([...ids].sort());
      expect((await pool().query("select version_id from version_events where event = 'delete' and version_id = any ($1)", [ids])).rowCount).toBe(3);
    });

    it("(b) a later version stays", async () => {
      const ids = await chain(3);
      expect(await erase(ids[1] as string)).toEqual({ ...ERASED, drafts: 1 });
      expect(await statuses(ids)).toEqual(["erased", "erased", "private"]);
      ok(await get(ids[2] as string, w().alice));
    });

    it("(c), (g) the walk stops at a shared version: it stays with the drafts behind it and with every other correction of it", async () => {
      for (const status of ["published", "superseded"] as const) {
        const [d1, d2] = (await chain(2, "published")) as [string, string];
        await pool().query("update item_versions set status = $2 where id = $1", [d2, status]);
        const n3 = await correction(d2, "N3");
        const n4 = await correction(d2, "N4");
        expect(await erase(n4), status).toEqual({ ...ERASED, sharedRemains: true });
        expect(await statuses([d1, d2, n3, n4]), status).toEqual(["superseded", status, "pending", "erased"]);
      }
    });

    it("(d) nothing is said of a shared version that the person or the agent may not read now", async () => {
      await addAgent(pool(), w().orgId, "ag-notfin", "approved");
      await addGrant(pool(), "ag-notfin", { selector: "private", actions: ["read", "delete"], effect: "allow" });
      await addGrant(pool(), "ag-notfin", { selector: "groups", actions: ["read"], effect: "allow" });
      await addGrant(pool(), "ag-notfin", { selector: "scope", scopeId: fin(), actions: ["read"], effect: "deny" });
      const [, d2] = (await chain(2, "published")) as [string, string];
      expect(await erase(await correction(d2, "N3"), w().alice, {}, "ag-notfin")).toEqual(ERASED);
      // One of a scope she is not in.
      const other = await a.e.put({ scope: w().scopes.other, kind: "group", writer: w().carol, title: "Hidden", content: "c" });
      expect(await erase(await correction(other, "N4"))).toEqual(ERASED);
    });

    it("the walk stops at an erased version, and at one that another person wrote", async () => {
      const ids = await chain(3);
      await pool().query("update item_versions set supersedes = null where id = $1", [ids[1]]);
      expect(await erase(ids[1] as string)).toEqual(ERASED);
      expect(await erase(ids[2] as string)).toEqual(ERASED);
      expect(await statuses(ids)).toEqual(["superseded", "erased", "erased"]);
      const bobs = await priv("bob");
      const mine = await a.e.put({ scope: w().scopes.priv.alice, kind: "private", writer: w().alice, title: "Mine", content: "c", supersedes: bobs });
      expect(await erase(mine)).toEqual(ERASED);
      expect(await statuses([bobs])).toEqual(["private"]);
    });

    it("(f) an approval that wins leaves the drafts too", async () => {
      const [d1] = (await chain(1)) as [string];
      await pool().query("update item_versions set status = 'superseded' where id = $1", [d1]);
      const d2 = await correction(d1, "D2");
      const holder = await pool().connect();
      try {
        await holder.query("begin");
        await holder.query("update item_versions set status = 'published', scope_id = $2, scope_kind = 'group', target_scope_id = null, target_scope_kind = null, version_number = 1 where id = $1", [d2, fin()]);
        const erasing = erase(d2);
        for (let i = 0; i < 200 && (await pool().query("select 1 from pg_locks where not granted")).rows.length === 0; i++) await new Promise((r) => setTimeout(r, 25));
        await holder.query("commit");
        expect(await erasing).toEqual({ kind: "hidden" });
      } finally {
        await holder.query("rollback").catch(() => undefined);
        holder.release();
      }
      expect(await statuses([d1, d2])).toEqual(["superseded", "published"]);
    });

    it("a stop leaves none behind: the resumer destroys the key of every one of them", async () => {
      const ids = await chain(3);
      const deks = await Promise.all(ids.map(dekOf));
      let calls = 0;
      const once: EraseDeps["ring"] = new Proxy(a.e.ring, { get: (t, k) => (k === "eraseDataKey" && ++calls > 1 ? () => Promise.reject(new Error("keyring down")) : ((v: unknown) => (typeof v === "function" ? v.bind(t) : v))(Reflect.get(t, k))) });
      await expect(erase(ids[2] as string, w().alice, { ring: once })).rejects.toThrow("keyring down");
      expect(await statuses(ids)).toEqual(["erased", "erased", "erased"]);
      await resumeAll();
      for (const dek of deks) expect(await wrapsOf(dek)).toBe(0);
      expect(await log()).toHaveLength(3);
      expect(await running()).toMatchObject([{ state: "complete" }]);
    });
  });

  it("a waiting version of another writer whose own key wraps are damaged goes back too, and does not hold the erase up (TC-CRYPT-042 (b))", async () => {
    const p2 = await a.proposal({ writer: w().bob });
    const z7 = await a.proposal({ writer: w().carol, target: org(), kind: "org" });
    await a.e.source(z7, p2, "observed", fin());
    const dek = await dekOf(z7);
    await a.e.kr.query("update item_data_keys set wrapped = set_byte(wrapped, 20, get_byte(wrapped, 20) # 1) where dek_id = $1", [dek]);
    expect(await erase(p2, w().bob)).toEqual(ERASED);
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

  describe("what its readers write next (REQ-SEC-070 item 7)", () => {
    const copies = async (id: string) =>
      (await pool().query("select source_version_id as id, recorded_scope_id as scope, via_version_id as via, kind from erased_sources where version_id = $1 order by 1, 2, 3", [id])).rows;
    /** The sources and the listed scopes that a note written now by this person would get. */
    const next = async (person: "alice" | "bob" | "carol") => {
      const ctx = await a.e.ctxFor(w()[person]);
      try {
        const who = { person: w()[person], privateScopeId: w().scopes.priv[person] };
        const snapshot = await snapshotForWrite(ctx.client, { ...who, declared: [] });
        return { snapshot, listed: await listedScopesForWrite(ctx.client, { ...who, snapshot }) };
      } finally {
        await ctx.abort();
      }
    };
    const everybody = async () => ({ alice: await next("alice"), bob: await next("bob"), carol: await next("carol") });
    const allReads = async () => (await pool().query("select * from readlog.entries order by version_id, person_handle, kind, recorded_scope_id, read_at")).rows;

    it("is checked against the same sources as without the delete: for its owner, for another reader, and for one who never read it", async () => {
      const live = await a.e.put({ scope: fin(), kind: "group", writer: w().carol, title: "Live", content: "c" });
      const id = await a.proposal();
      await a.e.source(id, live, "observed", fin());
      await a.e.source(id, "iv_removed", "request", w().scopes.other);
      await a.e.source(id, "iv_behind", "chain", org(), "iv_removed");
      await didRead(w().alice, id, w().scopes.priv.alice, 60);
      await didRead(w().carol, id, fin());
      await didRead(w().bob, id, fin(), 30 * 24 * 60); // outside the window
      const [before, reads] = [await everybody(), await allReads()];
      expect(before.alice.snapshot.map((r) => r.versionId)).toEqual(expect.arrayContaining([live, "iv_removed", "iv_behind"]));
      expect(before.carol.snapshot.filter((r) => r.kind === "chain").map((r) => r.versionId)).toEqual(expect.arrayContaining([live, "iv_removed", "iv_behind"]));
      expect(before.bob.snapshot).toEqual([]);
      expect(await erase(id)).toEqual(ERASED);
      expect(await everybody()).toEqual(before);
      expect(await allReads(), "an erase adds no entry to the read log and changes none").toEqual(reads);
    });

    it("a source that was read under two scopes keeps both", async () => {
      // A colleague's waiting note, read while it was for Finance, taken back and read again while it was for People. The note in between holds the first scope.
      const asked = await a.proposal({ writer: w().bob });
      const id = await priv();
      await a.e.source(id, asked, "observed", fin());
      await didRead(w().alice, asked, fin(), 50);
      await didRead(w().alice, id, w().scopes.priv.alice, 40);
      await didRead(w().alice, asked, w().scopes.other, 30);
      const before = await next("alice");
      expect(before.snapshot.filter((r) => r.versionId === asked && r.kind === "observed").map((r) => r.recordedScopeId).sort()).toEqual([fin(), w().scopes.other].sort());
      expect(await erase(id)).toEqual(ERASED);
      expect(await next("alice")).toEqual(before);
    });

    it("titles: the listed scopes are the same as before, and a title alone gives nobody a source (REQ-SEC-084 item 3)", async () => {
      const [opened, titled, waits, old] = [await priv(), await priv(), await a.proposal({ title: "Carol saw the title" }), await priv()];
      await listedIn(opened, "sc_a");
      await listedIn(opened, fin()); // a scope that the source set holds: no listed scope of what comes next
      await a.e.source(opened, "iv_observed", "observed", fin());
      await listedIn(titled, "sc_b");
      await a.e.source(titled, "iv_behind_title", "observed", w().scopes.other);
      await a.e.source(titled, "iv_chain", "chain", "sc_never", "iv_behind_title");
      await a.e.source(waits, "iv_of_waits", "observed", w().scopes.other);
      await listedIn(waits, "sc_of_waits");
      await listedIn(old, "sc_old");
      await didRead(w().alice, opened, w().scopes.priv.alice, 60);
      await didRead(w().alice, titled, w().scopes.priv.alice, 30, "listed");
      await didRead(w().alice, old, w().scopes.priv.alice, 30 * 24 * 60); // outside the window
      await didRead(w().carol, waits, fin(), 0, "listed");
      const before = await everybody();
      expect(before.alice.listed).toEqual(["sc_a", "sc_b", w().scopes.other].sort());
      expect(before.alice.snapshot.map((r) => r.versionId)).not.toContain("iv_behind_title");
      expect(before.carol).toEqual({ snapshot: [], listed: [fin()] });
      for (const id of [opened, titled, waits, old]) expect(await erase(id)).toEqual(ERASED);
      expect(await everybody()).toEqual(before);
      expect(await copies(titled)).toContainEqual({ id: null, scope: "sc_b", via: null, kind: "listed" });
    });

    it.each([
      ["with the read log maintenance once it is a day old, and nobody reads the table", null, []],
      ["also when the read log purge fails", "readlog.purge", ["read log maintenance failed; will retry"]],
      ["also when the links to delete a note cannot be removed", "witan_drop_delete_links", ["removing the links to delete a note failed; will retry"]],
    ])("the copy goes %s", async (_name, failing, logged) => {
      const [old, fresh] = [await priv(), await priv()];
      for (const id of [old, fresh]) {
        await a.e.source(id, "iv_observed", "observed", fin());
        await listedIn(id, "sc_a");
        expect(await erase(id)).toEqual(ERASED);
      }
      await pool().query("update erased_sources set kept_at = now() - case version_id when $1 then interval '24 hours 6 minutes' else interval '24 hours 4 minutes' end", [old]);
      const app = a.e.k.db.app;
      const query = ((sql: string, values?: unknown[]) => (failing !== null && sql.includes(failing) ? Promise.reject(new Error("locked")) : app.query(sql, values))) as typeof app.query;
      const links = async () => (await pool().query("select 1 from delete_links where version_id = $1", [late])).rowCount;
      const late = await priv();
      await pool().query("insert into delete_links values (sha256('late'), $1, $2, 'ag-all', now() - interval '2 hours', now() - interval '1 hour')", [late, w().alice]);
      const logs: string[] = [];
      const timer = startReadLogMaintenance({ query }, (m) => logs.push(m), 20);
      try {
        await vi.waitFor(async () => expect(await copies(old)).toEqual([]), { timeout: 5000 });
        // A link that is over goes too, whatever else fails.
        if (failing !== "witan_drop_delete_links") await vi.waitFor(async () => expect(await links()).toBe(0), { timeout: 5000 });
      } finally {
        timer.stop();
      }
      expect(new Set(logs)).toEqual(new Set(logged));
      expect(await copies(fresh)).toEqual([{ id: "iv_observed", scope: fin(), via: null, kind: "observed" }, { id: null, scope: "sc_a", via: null, kind: "listed" }]);
      await expect(a.e.k.db.app.query("select 1 from erased_sources")).rejects.toThrow(/permission denied/);
    });

    it("a note with many sources goes within the time a call has, and so does one with 1,000 earlier drafts", async () => {
      const id = await priv();
      await pool().query(
        `insert into version_sources (version_id, source_version_id, kind, recorded_scope_id, via_version_id)
         select $1, 'iv_direct_' || g, 'observed', $2, null from generate_series(1, 400) g
         union all select $1, 'iv_chain_' || g, 'chain', $2, 'iv_direct_' || (1 + g % 400) from generate_series(1, 2000) g`,
        [id, fin()],
      );
      // 1,000 drafts before it, each a source of the later ones, as in a day of rewriting one note.
      await pool().query(
        `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, writer_handle, body, dek_id, trust_level, agent_written, supersedes, superseded_at)
         select 'iv_old_' || g, v.item_id, v.org_id, v.scope_id, v.scope_kind, 'superseded', v.writer_handle, v.body, 'dk_old_' || g, v.trust_level, v.agent_written, case when g > 1 then 'iv_old_' || (g - 1) end, now()
           from item_versions v, generate_series(1, 1000) g where v.id = $1`,
        [id],
      );
      await pool().query("update item_versions set supersedes = 'iv_old_1000' where id = $1", [id]);
      await pool().query("insert into version_sources (version_id, source_version_id, kind, recorded_scope_id) select 'iv_old_' || g, 'iv_old_' || h, 'observed', $1 from generate_series(1, 1000) g, generate_series(1, 100) h where h < g", [w().scopes.priv.alice]);
      const ring: EraseDeps["ring"] = new Proxy(a.e.ring, { get: (t, k) => (k === "eraseDataKey" ? () => Promise.resolve(true) : ((v: unknown) => (typeof v === "function" ? v.bind(t) : v))(Reflect.get(t, k))) });
      const started = performance.now();
      expect(await erase(id, w().alice, { ring })).toEqual({ ...ERASED, drafts: 1000 });
      expect(performance.now() - started).toBeLessThan(10_000);
      expect(await copies(id)).toHaveLength(2400);
    });

    it("when the copy cannot be stored nothing changes", async () => {
      const id = await priv();
      await a.e.source(id, "iv_observed", "observed", fin());
      const before = await rowOf(id);
      await pool().query("alter table erased_sources add constraint no_more check (source_version_id <> 'iv_observed') not valid");
      try {
        await expect(erase(id)).rejects.toThrow();
      } finally {
        await pool().query("alter table erased_sources drop constraint no_more");
      }
      expect(await rowOf(id)).toEqual(before);
      expect(await wrapsOf(before.dek_id)).toBeGreaterThan(0);
      ok(await get(id, w().alice));
    });

    it("a read that starts while an erase is open waits for its end", async () => {
      const id = await priv();
      const eraser = await a.e.k.db.app.connect();
      const reader = await a.e.k.db.app.connect();
      try {
        await eraser.query("begin");
        await eraser.query("select set_config('witan.person', $1, true), set_config('witan.private_scope', $2, true)", [w().alice, w().scopes.priv.alice]);
        expect((await eraser.query("select * from witan_erase_lock($1)", [id])).rowCount).toBe(1);
        await reader.query("begin isolation level repeatable read");
        await reader.query("set local lock_timeout = '500ms'");
        await expect(reader.query("select witan_hold_reads(array[$1])", [id])).rejects.toMatchObject({ code: "55P03" });
      } finally {
        for (const c of [eraser, reader]) {
          await c.query("rollback").catch(() => undefined);
          c.release();
        }
      }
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
        expect(await erasing).toEqual(ERASED);
        expect((await next("alice")).snapshot.map((r) => r.versionId)).toContain("iv_observed");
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

    const tombstone = (id: string, action: string) =>
      pool().query("update item_versions set status = 'erased', body = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, erased_at = now(), erase_action_id = $2 where id = $1", [id, action]);
    /** Puts the data key ID of one row on another, as somebody who can write the item store can. */
    const swap = async (from: string, to: string): Promise<string> => {
      const dek = await dekOf(from);
      await pool().query("update item_versions set dek_id = 'dk_moved_' || id where id = $1", [from]);
      await pool().query("update item_versions set dek_id = $2 where id = $1", [to, dek]);
      return dek;
    };
    /** The end of a refused delete: no key destroyed, the action running, one alert that names the key and one line for each try. */
    const expectRefused = async (dek: string, wraps: number, line: RegExp, tries = 1): Promise<void> => {
      expect(await wrapsOf(dek)).toBe(wraps);
      expect(await running()).toMatchObject([{ state: "running" }]);
      expect(await alerts()).toMatchObject([{ kind: "item_row_mismatch", operator_ref: dek }]);
      expect(a.logs.filter((l) => line.test(l))).toHaveLength(tries);
    };

    it("the resumer destroys no key for a row that the audit log does not back (#221), and says so once to the admin", async () => {
      const id = await priv();
      const dek = await dekOf(id);
      await expect(erase(id, w().alice, { ring: down() })).rejects.toThrow("keyring down");
      const other = await priv("bob", "Another note");
      const otherDek = await dekOf(other);
      const action = (await rowOf(id)).erase_action_id as string;
      // Somebody with the item store marks a second version as a part of the action.
      await tombstone(other, action);
      await resumeAll();
      await resumeAll();
      expect(await wrapsOf(dek)).toBeGreaterThan(0);
      expect(await log()).toEqual([]);
      expect(await dekOf(other)).toBe(otherDek);
      await expectRefused(otherDek, 1, new RegExp(`${action}.*audit log does not name the version`), 2);
    });

    it("nor for one that only a record with a wrong MAC names", async () => {
      const real = await priv();
      expect(await erase(real)).toEqual(ERASED);
      const other = await priv("bob");
      const dek = await dekOf(other);
      await tombstone(other, "act_forged");
      await pool().query("delete from actions_in_progress");
      await pool().query("insert into actions_in_progress (action_id, kind, step, state) values ('act_forged', 'version.delete', 0, 'running')");
      // A copy of the real record that names bob's note, as somebody who can write the item store can make it.
      const { rows } = await pool().query("select * from audit_records where seq > $1 order by seq desc limit 1", [floor]);
      const r = rows[0];
      const forged = { ...r, seq: Number(r.seq) + 1, action_id: "act_forged", refs: JSON.parse(JSON.stringify(r.refs).replaceAll(real, other).replaceAll(w().scopes.priv.alice, w().scopes.priv.bob)) };
      const cols = Object.keys(forged);
      await pool().query("alter table audit_records disable trigger user");
      try {
        await pool().query(`insert into audit_records (${cols.map((c) => `"${c}"`).join(", ")}) values (${cols.map((_, n) => `$${n + 1}`).join(", ")})`, cols.map((c) => (c === "refs" || c === "attrs" || c === "detail" ? (forged[c] === null ? null : JSON.stringify(forged[c])) : forged[c])));
        await resumeAll();
        await expectRefused(dek, 1, /act_forged.*audit log does not name the version/);
      } finally {
        await pool().query("delete from audit_records where action_id = 'act_forged'");
        await pool().query("alter table audit_records enable trigger user");
      }
    });

    it("a delete of a note that names the key of another person's note, or of a shared one, destroys nothing (REQ-CRYPT-054)", async () => {
      for (const other of [await priv("bob"), await a.e.put({ scope: fin(), kind: "group", writer: w().alice, title: "S", content: "c" })]) {
        await pool().query("truncate actions_in_progress");
        await settleAllAlerts();
        await pool().query("delete from integrity_alerts");
        a.logs.length = 0;
        const id = await priv();
        const dek = await swap(other, id);
        await expect(erase(id)).rejects.toThrow("not the version's");
        expect(await log()).toEqual([]);
        await resumeAll();
        expect(await dekOf(id)).toBe(dek);
        await expectRefused(dek, 1, /the data key is not the version's/, 2);
      }
    });

    it("a finished action cannot be used again, also with the tombstone made to look like the other note", async () => {
      for (const victimOf of ["bob", "alice"] as const) {
        const id = await priv();
        expect(await erase(id)).toEqual(ERASED);
        const action = (await rowOf(id)).erase_action_id as string;
        const dek = await swap(await priv(victimOf), id);
        await pool().query("update item_versions set writer_handle = $2, scope_id = $3 where id = $1", [id, w()[victimOf], w().scopes.priv[victimOf]]);
        await pool().query("delete from actions_in_progress where action_id = $1", [action]);
        await pool().query("insert into actions_in_progress (action_id, kind, step, state) values ($1, 'version.delete', 0, 'running')", [action]);
        a.logs.length = 0;
        await resumeAll();
        expect(await wrapsOf(dek)).toBe(1);
        expect(a.logs.filter((l) => l.includes(`${action} (version.delete): the data key is not the version's`))).toHaveLength(1);
        expect(await alerts()).toContainEqual({ kind: "item_row_mismatch", operator_ref: dek, n: 1 });
      }
      expect(await log()).toHaveLength(2);
    });

    it("a stopped delete with the key, the scope and the handle of another person's note on its tombstone destroys nothing", async () => {
      const id = await priv();
      await expect(erase(id, w().alice, { ring: down() })).rejects.toThrow("keyring down");
      const dek = await swap(await priv("bob"), id);
      await pool().query("update item_versions set writer_handle = $2, scope_id = $3 where id = $1", [id, w().bob, w().scopes.priv.bob]);
      await resumeAll();
      await expectRefused(dek, 1, /the data key is not the version's/);
    });

    it("a waiting note with the shared wrap of an approval that stopped is erased whole, and so is one without wraps", async () => {
      const id = await a.proposal();
      const dek = await dekOf(id);
      const carol = await a.browserFor(w().carol);
      const fields = formFields((await carol.req("GET", `/approvals/${id}`)).body, `/approvals/${id}/confirm`);
      a.e.transitionStep.current = (step) => {
        if (step === "after_new_wrap") throw new Error("stop");
      };
      await carol.req("POST", `/approvals/${id}/confirm`, fields);
      a.e.transitionStep.current = undefined;
      expect((await a.e.kr.query("select wrap_kind from item_data_keys where dek_id = $1 order by 1", [dek])).rows.map((r) => r.wrap_kind)).toEqual(["person", "shared"]);
      expect(await erase(id)).toEqual(ERASED);
      expect(await wrapsOf(dek)).toBe(0);
      const none = await priv();
      await a.e.kr.query("delete from item_data_keys where dek_id = $1", [await dekOf(none)]);
      expect(await erase(none)).toEqual(ERASED);
      expect((await log()).map((e) => e.scope)).toEqual(["", ""]);
      expect(await alerts()).toEqual([]);
    });

    it("a second destroy waits until the first one ends, and takes the next number", async () => {
      const [one, two] = [await a.e.kr.connect(), await a.e.kr.connect()];
      const call = "select witan_erase_data_key($1, $2, 'sc_x', now(), 'act_x', '') as ok";
      try {
        await one.query("begin");
        expect((await one.query(call, ["iv_1", "dk_1"])).rows).toEqual([{ ok: true }]);
        const second = two.query(call, ["iv_2", "dk_2"]);
        await Promise.race([second, new Promise((r) => setTimeout(r, 300))]);
        await one.query("commit");
        expect((await second).rows).toEqual([{ ok: true }]);
      } finally {
        await one.query("rollback").catch(() => undefined);
        one.release();
        two.release();
      }
      expect((await log()).map((e) => [e.entry, e.version_id])).toEqual([[1, "iv_1"], [2, "iv_2"]]);
    });

    it("entries of the erasure log are numbered without gaps, also when erases overlap", async () => {
      const ids = await Promise.all([1, 2, 3, 4].map((n) => priv("alice", `Note ${n}`)));
      for (const r of await Promise.all(ids.map((id) => erase(id)))) expect(r).toEqual(ERASED);
      expect((await log()).map((e) => e.entry)).toEqual([1, 2, 3, 4]);
    });
  });

  it("runs once more after PostgreSQL ended it as the victim of a deadlock", async () => {
    const id = await priv();
    let first = true;
    const audit: EraseDeps["audit"] = {
      ...a.audit.audit,
      append: (...args) => {
        if (!first) return a.audit.audit.append(...args);
        first = false;
        return Promise.reject(Object.assign(new Error("deadlock detected"), { code: "40P01" }));
      },
    };
    expect(await erase(id, w().alice, { audit })).toEqual(ERASED);
    expect(await audited()).toHaveLength(1);
  });

  it("the return of others' versions answers for an erased version of a private scope only", async () => {
    const shared = await a.e.put({ scope: fin(), kind: "group", writer: w().alice, title: "S", content: "c" });
    for (const [id, answer] of [[await priv(), true], [shared, false]] as const) {
      const c = await pool().connect();
      try {
        await c.query("begin");
        await c.query("update item_versions set status = 'erased', body = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, version_number = null, approver_handle = null, erased_at = now(), erase_action_id = 'act_x' where id = $1", [id]);
        expect((await c.query("select witan_changed_in_this_transaction($1) as ok", [id])).rows).toEqual([{ ok: answer }]);
      } finally {
        await c.query("rollback");
        c.release();
      }
    }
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
      expect(first === "erase" ? r1 : r2).toEqual(first === "erase" ? ERASED : { kind: "hidden" });
      expect((await a.stateOf(id)).status).toBe(first === "erase" ? "erased" : "published");
      if (first === "confirm") ok(await get(id, w().carol));
    }
  });
});
