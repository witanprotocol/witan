// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one admin commit path (plan Task 2): single use, the bound state, the role re-read under the org lock (REQ-SEC-082 item 1), freshness from the
// table (REQ-SEC-048, 077 item 4), rollback of everything on a failed append (REQ-AUD-023), and the floors (REQ-CRYPT-128 items 5 and 6, Cass R2-I1, R3-N2).
import { randomUUID } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { FloorCollector } from "../../src/accounts/store.js";
import type { AdminActor, FormKind } from "../../src/admin/api.js";
import { AdminAbort, runAdminAction, withAdminTransaction, type AdminTx, type BodyResult, type RunDeps, type RunOpts } from "../../src/admin/commit.js";
import { issueForm, type Bound } from "../../src/admin/forms.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { insertGroup } from "../helpers/accounts.js";
import { sampleEntry } from "../helpers/audit.js";
import { startFactorWorld, type FactorWorld } from "../helpers/factors.js";
import { firstLocks, outOfOrder, traced } from "../helpers/lock-trace.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

describe("runAdminAction and withAdminTransaction", () => {
  let w: FactorWorld;
  let deps: RunDeps;
  let pool: Pool;

  beforeAll(async () => {
    w = await startFactorWorld();
    pool = w.k.db.pool;
    deps = { pool: w.k.db.app, audit: w.audit.audit, accounts: w.store, clock: w.clock, records: w.store, totpDisabled: async () => false };
  });
  afterAll(async () => {
    await w?.audit.stop();
    await w?.k.stop();
  });

  /** An admin and a page session; `fresh` false gives a session with no second factor verified. */
  const newActor = async (o: { fresh?: boolean } = {}): Promise<AdminActor> => {
    const handle = await w.mkUser(uniq("admin"), { admin: true });
    const s = await w.sessions.createPageSession(handle, o.fresh === false ? {} : { secondFactorAt: w.clock.now() });
    return { handle, pageSessionId: s.id } as AdminActor;
  };
  const groupGen = async (groupId: string): Promise<number> => Number((await pool.query<{ generation: string }>("select generation from groups where id = $1", [groupId])).rows[0]?.generation);
  const members = async (groupId: string): Promise<number> => (await pool.query("select 1 from group_members where group_id = $1", [groupId])).rows.length;
  const personId = async (h: PersonHandle): Promise<string> => (await pool.query<{ id: string }>("select id from persons where person_handle = $1", [h])).rows[0]?.id as string;
  const form = async (actor: AdminActor, kind: FormKind, ref: string, bound: Bound): Promise<string> => issueForm(w.k.db.app, actor.pageSessionId, kind, ref, bound);
  const groupOpts = (groupId: string, extra: Partial<RunOpts> = {}): RunOpts => ({
    locks: { org: "share" },
    current: async (tx) => {
      const r = await tx.query<{ generation: string }>("select generation from groups where id = $1", [groupId]);
      return r.rows[0] ? { generation: Number(r.rows[0].generation) } : null;
    },
    ...extra,
  });
  /** A member add: one row and its audit record, the append last. */
  const addMember =
    (groupId: string, member: string, ran?: { n: number }) =>
    async (tx: AdminTx): Promise<BodyResult<never>> => {
      if (ran) ran.n++;
      await tx.client.query("insert into group_members (group_id, person_id) values ($1, $2)", [groupId, member]);
      await tx.append(sampleEntry());
      return { kind: "done", line: "factors_reset" };
    };
  const newGroup = async (): Promise<{ id: string; gen: number }> => {
    const id = await insertGroup(pool, uniq("g"));
    return { id, gen: await groupGen(id) };
  };

  it("a form posted twice is `stale` `used` the second time and changes nothing", async () => {
    const actor = await newActor();
    const g = await newGroup();
    const m = await personId(await w.mkUser(uniq("m")));
    const token = await form(actor, "group.member_add", g.id, { generation: g.gen });
    expect(await runAdminAction(deps, actor, token, "group.member_add", g.id, groupOpts(g.id), addMember(g.id, m))).toEqual({ kind: "done", line: "factors_reset" });
    const ran = { n: 0 };
    expect(await runAdminAction(deps, actor, token, "group.member_add", g.id, groupOpts(g.id), addMember(g.id, m, ran))).toEqual({ kind: "stale", why: "used" });
    expect(ran.n).toBe(0);
    expect(await members(g.id)).toBe(1);
  });

  it("a form of another session, kind or object is `forbidden`", async () => {
    const actor = await newActor();
    const other = await newActor();
    const g = await newGroup();
    const token = await form(other, "group.member_add", g.id, { generation: g.gen });
    expect(await runAdminAction(deps, actor, token, "group.member_add", g.id, groupOpts(g.id), addMember(g.id, "x"))).toEqual({ kind: "forbidden" });
    const mine = await form(actor, "group.member_add", g.id, { generation: g.gen });
    expect(await runAdminAction(deps, actor, mine, "group.member_remove", g.id, groupOpts(g.id), addMember(g.id, "x"))).toEqual({ kind: "forbidden" });
    expect(await runAdminAction(deps, actor, mine, "group.member_add", "other", groupOpts(g.id), addMember(g.id, "x"))).toEqual({ kind: "forbidden" });
  });

  it("a generation that moved since the form was shown is `stale` `changed` with the current state, and the body never runs", async () => {
    const actor = await newActor();
    const g = await newGroup();
    const token = await form(actor, "group.member_add", g.id, { generation: g.gen });
    await pool.query("update groups set sealed_name = decode('0102', 'hex') where id = $1", [g.id]);
    const ran = { n: 0 };
    expect(await runAdminAction(deps, actor, token, "group.member_add", g.id, groupOpts(g.id), addMember(g.id, "x", ran))).toEqual({ kind: "stale", why: "changed", current: { generation: g.gen + 1 } });
    expect(ran.n).toBe(0);
  });

  it("an actor demoted or disabled after the form was shown changes nothing (`not_admin`)", async () => {
    for (const change of ["update users set is_admin = false where person_id = $1", "update users set status = 'disabled' where person_id = $1"]) {
      const actor = await newActor();
      const g = await newGroup();
      const m = await personId(await w.mkUser(uniq("m")));
      const token = await form(actor, "group.member_add", g.id, { generation: g.gen });
      await pool.query(change, [await personId(actor.handle)]);
      expect(await runAdminAction(deps, actor, token, "group.member_add", g.id, groupOpts(g.id), addMember(g.id, m))).toEqual({ kind: "not_admin" });
      expect(await members(g.id)).toBe(0);
    }
  });

  it("a demotion that takes the org lock after the role re-read waits until the action has committed (two connections)", async () => {
    const actor = await newActor();
    const g = await newGroup();
    const m = await personId(await w.mkUser(uniq("m")));
    const token = await form(actor, "group.member_add", g.id, { generation: g.gen });
    let reached!: () => void;
    const atBody = new Promise<void>((r) => (reached = r));
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const action = runAdminAction(deps, actor, token, "group.member_add", g.id, groupOpts(g.id), async (tx) => {
      reached();
      await gate;
      return addMember(g.id, m)(tx);
    });
    await atBody;
    const demoter: PoolClient = await pool.connect();
    let demoted = false;
    const actorId = await personId(actor.handle);
    const demotion = (async () => {
      await demoter.query("begin");
      await demoter.query("select 1 from org for update");
      await demoter.query("update users set is_admin = false where person_id = $1", [actorId]);
      await demoter.query("commit");
      demoted = true;
    })();
    await new Promise((r) => setTimeout(r, 300));
    expect(demoted).toBe(false);
    release();
    expect(await action).toEqual({ kind: "done", line: "factors_reset" });
    await demotion;
    demoter.release();
    expect(await members(g.id)).toBe(1);
  });

  it("an admin whose every active factor is held gets `held` with the earliest end on a fresh row, never a step-up, and passes a not-fresh row", async () => {
    const actor = await newActor({ fresh: false });
    const ends = new Date(w.clock.now().getTime() + 3_600_000).toISOString();
    const r = await w.store.changeRecord(actor.handle, (rec) => void (rec.totp = { secret: "c2VjcmV0", holdEndsAt: ends }));
    expect(r.kind).toBe("ok");
    const g = await newGroup();
    const m = await personId(await w.mkUser(uniq("m")));
    const add = await form(actor, "group.member_add", g.id, { generation: g.gen });
    expect(await runAdminAction(deps, actor, add, "group.member_add", g.id, groupOpts(g.id), addMember(g.id, m))).toEqual({ kind: "held", until: ends });
    const remove = await form(actor, "group.member_remove", g.id, { generation: g.gen });
    expect((await runAdminAction(deps, actor, remove, "group.member_remove", g.id, groupOpts(g.id), addMember(g.id, m))).kind).toBe("done");
  });

  it("an admin with no active factor gets `no_factor` on a fresh row and passes a not-fresh row", async () => {
    const actor = await newActor({ fresh: false });
    const g = await newGroup();
    const m = await personId(await w.mkUser(uniq("m")));
    const add = await form(actor, "group.member_add", g.id, { generation: g.gen });
    expect(await runAdminAction(deps, actor, add, "group.member_add", g.id, groupOpts(g.id), addMember(g.id, m))).toEqual({ kind: "no_factor" });
    const remove = await form(actor, "group.member_remove", g.id, { generation: g.gen });
    expect((await runAdminAction(deps, actor, remove, "group.member_remove", g.id, groupOpts(g.id), addMember(g.id, m))).kind).toBe("done");
  });

  it("a session that is not fresh gets `stepup` and the form stays unused, so the same form goes through after the step-up", async () => {
    const actor = await newActor({ fresh: false });
    await w.bindTotp(actor.handle);
    const g = await newGroup();
    const m = await personId(await w.mkUser(uniq("m")));
    const token = await form(actor, "group.member_add", g.id, { generation: g.gen });
    const opts = groupOpts(g.id, { draft: () => "d1" as never });
    expect(await runAdminAction(deps, actor, token, "group.member_add", g.id, opts, addMember(g.id, m))).toEqual({ kind: "stepup", draftKey: "d1" });
    await pool.query("update page_sessions set second_factor_at = $2 where id = $1", [actor.pageSessionId, w.clock.now()]);
    expect((await runAdminAction(deps, actor, token, "group.member_add", g.id, opts, addMember(g.id, m))).kind).toBe("done");
  });

  it("revoking sessions needs freshness only against an admin, read under the org lock; a grant save follows the server's diff", async () => {
    const actor = await newActor({ fresh: false });
    await w.bindTotp(actor.handle);
    const member = await w.mkUser(uniq("member"));
    const other = await w.mkUser(uniq("admin2"), { admin: true });
    const done = async (): Promise<BodyResult<never>> => ({ kind: "done", line: "factors_reset" });
    const t1 = await form(actor, "account.sessions_revoke", member, {});
    expect((await runAdminAction(deps, actor, t1, "account.sessions_revoke", member, { locks: { org: "share" }, target: member }, done)).kind).toBe("done");
    const t2 = await form(actor, "account.sessions_revoke", other, {});
    expect((await runAdminAction(deps, actor, t2, "account.sessions_revoke", other, { locks: { org: "share" }, target: other }, done)).kind).toBe("stepup");
    for (const widens of [true, false]) {
      const t = await form(actor, "agent.grants", "e1", {});
      const r = await runAdminAction(deps, actor, t, "agent.grants", "e1", { locks: { org: "share" }, widens: async () => widens }, done);
      expect(r.kind).toBe(widens ? "stepup" : "done");
    }
  });

  it("a failed audit append rolls back everything, the form use included", async () => {
    const actor = await newActor();
    const g = await newGroup();
    const m = await personId(await w.mkUser(uniq("m")));
    const token = await form(actor, "group.member_add", g.id, { generation: g.gen });
    w.audit.hooks.afterAppend = () => {
      throw new Error("injected");
    };
    try {
      expect(await runAdminAction(deps, actor, token, "group.member_add", g.id, groupOpts(g.id), addMember(g.id, m))).toEqual({ kind: "unavailable" });
    } finally {
      delete w.audit.hooks.afterAppend;
    }
    expect(await members(g.id)).toBe(0);
    expect(await groupGen(g.id)).toBe(g.gen);
    expect((await runAdminAction(deps, actor, token, "group.member_add", g.id, groupOpts(g.id), addMember(g.id, m))).kind).toBe("done");
  });

  it("a confirm uses the form and issues a new one bound to the same state; the second post commits", async () => {
    const actor = await newActor();
    const g = await newGroup();
    const m = await personId(await w.mkUser(uniq("m")));
    const token = await form(actor, "group.member_add", g.id, { generation: g.gen });
    const body = async (tx: AdminTx, bound: Bound): Promise<BodyResult<never>> =>
      bound["confirmed"] === "no_admin_factor" ? addMember(g.id, m)(tx) : { kind: "confirm", warning: "no_admin_factor" };
    const first = await runAdminAction(deps, actor, token, "group.member_add", g.id, groupOpts(g.id), body);
    if (first.kind !== "confirm") throw new Error(`expected confirm, got ${first.kind}`);
    expect(first.warning).toBe("no_admin_factor");
    expect(await members(g.id)).toBe(0);
    expect(await runAdminAction(deps, actor, token, "group.member_add", g.id, groupOpts(g.id), body)).toEqual({ kind: "stale", why: "used" });
    expect((await runAdminAction(deps, actor, first.token, "group.member_add", g.id, groupOpts(g.id), body)).kind).toBe("done");
    expect(await members(g.id)).toBe(1);
  });

  describe("floors and after-commit steps", () => {
    const touch = async (tx: AdminTx, carol: PersonHandle, collector: FloorCollector): Promise<number> => {
      const changed = await w.store.changeWithin(tx.client, carol, () => undefined, collector);
      if (changed.kind !== "ok") throw new Error(changed.kind);
      return changed.record.generation;
    };
    const opened = async (h: PersonHandle): Promise<number> => {
      const r = await w.store.openRecord(h);
      if (r.kind !== "ok") throw new Error(r.kind);
      return r.record.generation;
    };

    it("a fault after the record change and before the commit leaves the floor at the committed generation and the record opening; the sealed n + 1 is never raised", async () => {
      const actor = await newActor();
      const carol = await w.mkUser(uniq("carol"));
      const n = await opened(carol);
      const token = await form(actor, "account.reset", carol, {});
      let ran = false;
      const attempt = runAdminAction(deps, actor, token, "account.reset", carol, { locks: { org: "share" } }, async (tx, _bound, collector) => {
        await touch(tx, carol, collector);
        collector.afterCommit.push(async () => void (ran = true));
        throw new Error("fault before commit");
      });
      await expect(attempt).rejects.toThrow("fault before commit");
      expect(await w.ring.floorOf(carol)).toBe(n);
      expect(await opened(carol)).toBe(n);
      expect(ran).toBe(false);
    });

    it("after a commit the floor is n + 1 before the answer, and the after-commit steps ran", async () => {
      const actor = await newActor();
      const carol = await w.mkUser(uniq("carol"));
      const n = await opened(carol);
      const token = await form(actor, "account.reset", carol, {});
      let ran = false;
      const r = await runAdminAction(deps, actor, token, "account.reset", carol, { locks: { org: "share" } }, async (tx, _bound, collector) => {
        await touch(tx, carol, collector);
        collector.afterCommit.push(async () => void (ran = true));
        await tx.append(sampleEntry(carol));
        return { kind: "done", line: "factors_reset" };
      });
      expect(r.kind).toBe("done");
      expect(await w.ring.floorOf(carol)).toBe(n + 1);
      expect(ran).toBe(true);
      expect(await opened(carol)).toBe(n + 1);
    });

    it("an abort ends with its result and runs no after-commit step", async () => {
      const actor = await newActor();
      const token = await form(actor, "account.reset", "x", {});
      let ran = false;
      const r = await runAdminAction(deps, actor, token, "account.reset", "x", { locks: { org: "share" } }, async (_tx, _b, collector) => {
        collector.afterCommit.push(async () => void (ran = true));
        throw new AdminAbort({ kind: "refused", reason: "last_admin" });
      });
      expect(r).toEqual({ kind: "refused", reason: "last_admin" });
      expect(ran).toBe(false);
    });

    it("withAdminTransaction alone retries the whole transaction on an audit conflict, with a new collector each attempt (R3-N2)", async () => {
      const carol = await w.mkUser(uniq("carol"));
      const n = await opened(carol);
      let attempts = 0;
      let conflicts = 0;
      w.audit.hooks.afterSeqAssigned = () => {
        if (conflicts++ === 0) throw Object.assign(new Error("conflict"), { code: "40001" });
      };
      const seen: FloorCollector[] = [];
      try {
        const out = await withAdminTransaction(deps, { locks: { org: "update" } }, async (tx, collector) => {
          attempts++;
          seen.push(collector);
          expect(collector.sealed.size).toBe(0);
          expect(collector.afterCommit).toHaveLength(0);
          const g = await touch(tx, carol, collector);
          await tx.append(sampleEntry(carol));
          return g;
        });
        expect(out).toBe(n + 1);
      } finally {
        delete w.audit.hooks.afterSeqAssigned;
      }
      expect(attempts).toBe(2);
      expect(seen[0]).not.toBe(seen[1]);
      expect(await w.ring.floorOf(carol)).toBe(n + 1);
    });
  });

  it("takes its locks in the one order: the names lock, org, the form row, then the rows of the body", async () => {
    const actor = await newActor();
    const carol = await w.mkUser(uniq("carol"));
    const { pool: tracedPool, trace } = traced(w.k.db.app);
    const token = await form(actor, "account.reset", carol, {});
    const r = await runAdminAction({ ...deps, pool: tracedPool }, actor, token, "account.reset", carol, { locks: { names: true, org: "share" } }, async (tx, _b, collector) => {
      const changed = await w.store.changeWithin(tx.client, carol, () => undefined, collector);
      if (changed.kind !== "ok") throw new Error(changed.kind);
      await tx.append(sampleEntry(carol));
      return { kind: "done", line: "factors_reset" };
    });
    expect(r.kind).toBe("done");
    const statements = trace.transactions.find((t) => t.some((s) => /from org for share/.test(s))) ?? [];
    const locks = firstLocks(statements);
    expect(locks.slice(0, 4)).toEqual(["org", "admin_forms", "persons", "account_records"]);
    expect(outOfOrder(locks)).toEqual([]);
    const advisory = statements.findIndex((s) => /pg_advisory_xact_lock/.test(s));
    expect(advisory).toBeGreaterThanOrEqual(0);
    expect(advisory).toBeLessThan(statements.findIndex((s) => /from org for share/.test(s)));
  });
});
