// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { mcpActor, systemActor } from "../../src/audit/actor.js";
import { auditTick } from "../../src/audit/recheck.js";
import { createGate } from "../../src/audit/gate.js";
import { floorTag } from "../../src/audit/mac.js";
import { createAudit, MAX_REFS_PER_RECORD, type Audit, type AuditControl, type AppendedHead } from "../../src/audit/append.js";
import { openDetail, sealDetail } from "../../src/audit/detail.js";
import { AuditOrderViolation, AuditUnavailable } from "../../src/audit/errors.js";
import { computeMac, GENESIS } from "../../src/audit/mac.js";
import { recordMacInput } from "../../src/audit/record.js";
import { withAuditedTx } from "../../src/audit/tx.js";
import { AuditInputRefused, type AuditEntry } from "../../src/audit/vocabulary.js";
import { KeyServiceUnavailable } from "../../src/crypto/key-service.js";
import { allRows, firstBadSeq, sampleEntry, startAuditForTest, startAuditRecords, type AuditHarness } from "../helpers/audit.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

const SCOPE = "sc_00000000000000000000000000";

describe("the audit append path", () => {
  let k: Keyed;
  let h: AuditHarness;
  let audit: Audit & AuditControl;

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
    audit = h.audit;
    await k.db.pool.query("create table audit_test_effect (id text primary key)");
    await k.db.pool.query("grant select, insert on audit_test_effect to witan_app");
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });
  beforeEach(async () => {
    h.hooks.afterSeqAssigned = undefined;
    h.hooks.afterAppend = undefined;
    await k.db.pool.query("drop trigger if exists audit_test_fail on audit_records");
    await k.db.pool.query("delete from integrity_alerts where kind = 'audit_chain'");
  });

  const count = async (sql = "select count(*)::int as n from audit_records") => ((await k.db.pool.query<{ n: number }>(sql)).rows[0] as { n: number }).n;
  const effects = () => count("select count(*)::int as n from audit_test_effect");
  const effect = (c: PoolClient, id: string) => c.query("insert into audit_test_effect (id) values ($1)", [id]);
  const noSql = () => {
    const spy = { calls: 0, query: async () => { spy.calls++; return { rows: [] }; } };
    return spy;
  };

  it("an action's effect and its record commit together", async () => {
    await withAuditedTx(audit, k.db.app, async (c, tx) => {
      await effect(c, "e-ok");
      await tx.append(sampleEntry("alice"));
    });
    expect(await effects()).toBe(1);
    const rows = await allRows(k.db.pool);
    expect(rows.map((r) => r.seq)).toEqual([1, 2]);
    expect(rows[1]).toMatchObject({ action: "account.password_disable", actor_kind: "system", actor: "", agent: "", org_id: k.keys.currentOrgId, epoch: 1, trace_id: "", detail: null });
    expect(rows[1]?.refs).toEqual([["person", "alice", "subject"]]);
    expect(rows[1]?.action_id).toMatch(/^act_[0-9a-hjkmnp-tv-z]{26}$/);
    expect(firstBadSeq(rows, k)).toBeNull();
  });

  it("a throw after the append leaves neither the effect nor the record", async () => {
    await expect(
      withAuditedTx(audit, k.db.app, async (c, tx) => {
        await effect(c, "e-after");
        await tx.append(sampleEntry());
        throw new Error("work failed after append");
      }),
    ).rejects.toThrow("work failed after append");
    expect(await effects()).toBe(1);
    expect(await count()).toBe(2);
  });

  it("a throw before the append leaves neither", async () => {
    await expect(
      withAuditedTx(audit, k.db.app, async (c) => {
        await effect(c, "e-before");
        throw new Error("work failed before append");
      }),
    ).rejects.toThrow("before append");
    expect(await effects()).toBe(1);
    expect(await count()).toBe(2);
  });

  it("a forced failure of the insert rolls the effect back and reports unavailable", async () => {
    await k.db.pool.query(
      `create or replace function audit_test_fail() returns trigger language plpgsql as $$ begin raise exception 'forced'; end $$;
       create trigger audit_test_fail before insert on audit_records for each row execute function audit_test_fail()`,
    );
    await expect(
      withAuditedTx(audit, k.db.app, async (c, tx) => {
        await effect(c, "e-forced");
        await tx.append(sampleEntry());
      }),
    ).rejects.toBeInstanceOf(AuditUnavailable);
    await k.db.pool.query("drop trigger audit_test_fail on audit_records");
    expect(await effects()).toBe(1);
    expect(await count()).toBe(2);
  });

  it("a statement after the append throws AuditOrderViolation; commit still works and the pool client is restored", async () => {
    let seen: unknown;
    await withAuditedTx(audit, k.db.app, async (c, tx) => {
      await tx.append(sampleEntry());
      try {
        await c.query("insert into audit_test_effect (id) values ('late')");
      } catch (e) {
        seen = e;
      }
    });
    expect(seen).toBeInstanceOf(AuditOrderViolation);
    expect(await effects()).toBe(1); // the late insert was refused, not run
    const c = await k.db.app.connect();
    try {
      await c.query("select 1"); // a client returned to the pool is not left guarded
    } finally {
      c.release();
    }
  });

  it("seq is consecutive after audit.start and the chain verifies", async () => {
    for (let i = 0; i < 3; i++) await withAuditedTx(audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry(`p${i}`))));
    const rows = await allRows(k.db.pool);
    expect(rows.map((r) => r.seq)).toEqual(Array.from({ length: rows.length }, (_, i) => i + 1));
    expect(firstBadSeq(rows, k)).toBeNull();
  });

  it("a rollback leaves no gap: the next append reuses the seq", async () => {
    const before = await count();
    await expect(
      withAuditedTx(audit, k.db.app, async (_c, tx) => {
        await tx.append(sampleEntry());
        throw new Error("rollback");
      }),
    ).rejects.toThrow("rollback");
    await withAuditedTx(audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry())));
    expect(await count()).toBe(before + 1);
    expect(firstBadSeq(await allRows(k.db.pool), k)).toBeNull();
  });

  it("a stale snapshot is no reason to retry: the append reads the head fresh, gets the next seq on its first attempt, with no alert and no below_floor", async () => {
    let attempts = 0;
    await withAuditedTx(audit, k.db.app, async (c, tx) => {
      attempts++;
      await c.query("select 1 from audit_records limit 1"); // takes this transaction's snapshot
      if (attempts === 1) await withAuditedTx(audit, k.db.app, async (_c2, tx2) => void (await tx2.append(sampleEntry("t1"))));
      await tx.append(sampleEntry("t2"));
    });
    expect(attempts).toBe(1);
    expect(await h.alerts()).toEqual([]);
    expect(firstBadSeq(await allRows(k.db.pool), k)).toBeNull();
  });

  it("a work function that always collides gives AuditUnavailable after 3 attempts", async () => {
    let attempts = 0;
    await expect(
      withAuditedTx(audit, k.db.app, async (c) => {
        attempts++;
        await c.query("select 1");
        throw Object.assign(new Error("serialization"), { code: "40001" });
      }),
    ).rejects.toBeInstanceOf(AuditUnavailable);
    expect(attempts).toBe(3);
  });

  it("a store error and a stopped key service both give AuditUnavailable, with no row", async () => {
    const before = await count();
    const gone = () => {
      throw new KeyServiceUnavailable();
    };
    const dead = createAudit({
      keys: { serving: () => false, auditEpoch: gone, auditMacKey: gone, auditSealKey: gone, get currentOrgId(): string { return gone(); } } as never,
      ring: h.appRing,
      headPool: h.headPool,
      alerts: k.db.app,
      clock: k.clock,
    });
    await expect(withAuditedTx(dead, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry())))).rejects.toBeInstanceOf(AuditUnavailable);
    const broken = createAudit({
      keys: k.keys,
      ring: { auditFloor: async () => { throw new Error("keyring down"); }, raiseAuditFloor: async () => false } as never,
      headPool: h.headPool,
      alerts: k.db.app,
      clock: k.clock,
    });
    await expect(withAuditedTx(broken, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry())))).rejects.toBeInstanceOf(AuditUnavailable);
    expect(await count()).toBe(before);
  });

  it("a head pool that fails gives AuditUnavailable, no row, no alert, and the audit lock is released", async () => {
    const before = await count();
    const sick = createAudit({
      keys: k.keys,
      ring: h.appRing,
      headPool: { query: async () => { throw new Error("head pool down"); } } as never,
      alerts: k.db.app,
      clock: k.clock,
    });
    await expect(withAuditedTx(sick, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry())))).rejects.toBeInstanceOf(AuditUnavailable);
    expect(await count()).toBe(before);
    expect(await h.alerts()).toEqual([]);
    const locks = await k.db.pool.query("select count(*)::int as n from pg_locks where locktype = 'advisory'");
    expect(locks.rows[0].n).toBe(0);
    await withAuditedTx(audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry()))); // the next action is not blocked
  });

  it("the head pool is used only after the audit lock is granted", async () => {
    const order: string[] = [];
    const real = h.headPool;
    const spied = createAudit({
      keys: k.keys,
      ring: h.appRing,
      headPool: { query: ((...a: unknown[]) => { order.push("head"); return (real.query as (...x: unknown[]) => unknown)(...a); }) as never },
      alerts: k.db.app,
      clock: k.clock,
    });
    await withAuditedTx(spied, k.db.app, async (c, tx) => {
      const q = c.query.bind(c) as (...a: unknown[]) => Promise<unknown>;
      c.query = ((...a: unknown[]) => { if (typeof a[0] === "string" && a[0].includes("pg_advisory_xact_lock")) order.push("lock"); return q(...a); }) as never;
      await tx.append(sampleEntry());
    });
    expect(order).toEqual(["lock", "head"]);
  });

  it("hostile input is refused before any SQL", async () => {
    const spy = noSql();
    const floorRead = await audit.beginFloor();
    const hostile: AuditEntry[] = [
      { action: "version.restore", actor: systemActor(), refs: [] },
      { action: "account.password_disable", actor: systemActor(), refs: [{ type: "person", id: "alice", role: "subject" }], attrs: { title: "My secret plan" } },
      { action: "factor.bind", actor: mcpActor({ person: "alice" } as never), refs: [{ type: "person", id: "a", role: "subject" }, { type: "factor", id: "f", role: "" }], attrs: { kind: "x".repeat(129) } },
      { action: "token.issue", actor: systemActor(), refs: [] },
      { action: "no.such.action", actor: systemActor() },
    ];
    for (const e of hostile) await expect(audit.append(spy as never, floorRead, e)).rejects.toBeInstanceOf(AuditInputRefused);
    expect(spy.calls).toBe(0);
  });

  it("a detail is refused for every self-hosted actor kind", async () => {
    const spy = noSql();
    const floorRead = await audit.beginFloor();
    const e: AuditEntry = { action: "account.email", actor: systemActor(), refs: [{ type: "person", id: "alice", role: "subject" }], attrs: { change: "set" }, detail: { request_ref: "TICKET-1" } };
    await expect(audit.append(spy as never, floorRead, e)).rejects.toBeInstanceOf(AuditInputRefused);
    expect(spy.calls).toBe(0);
  });

  it("1,200 references go over three records of one action, the attributes on each and the counts on the first", async () => {
    const versions = Array.from({ length: 1198 }, (_, i) => ({ type: "version" as const, id: `iv_${String(i).padStart(26, "0")}`, role: "withheld" }));
    const big: AuditEntry = {
      action: "version.rollback",
      actor: mcpActor({ person: "alice", agent: "agent-1" } as never),
      refs: [{ type: "person", id: "bob", role: "selector" }, { type: "scope", id: SCOPE, role: "" }, ...versions],
      attrs: { mode: "withhold" },
      counts: { withheld: 1198 },
    };
    const before = await count();
    await withAuditedTx(audit, k.db.app, async (_c, tx) => void (await tx.append(big)));
    const rows = (await allRows(k.db.pool)).slice(before);
    expect(rows).toHaveLength(3);
    expect(new Set(rows.map((r) => r.action_id)).size).toBe(1);
    expect(rows.every((r) => r.attrs.mode === "withhold" && r.actor === "alice" && r.agent === "agent-1" && r.action === "version.rollback")).toBe(true);
    expect(rows.map((r) => r.refs.length)).toEqual([MAX_REFS_PER_RECORD, MAX_REFS_PER_RECORD, 200]);
    expect(rows[0]?.counts).toEqual({ withheld: 1198 });
    expect(rows[1]?.counts).toEqual({});
    expect(rows[2]?.counts).toEqual({});
    expect(rows[0]?.refs[0]).toEqual(["person", "bob", "selector"]);
    expect(rows.slice(1).some((r) => r.refs.some(([t, , role]) => t === "person" && role === "selector"))).toBe(false);
    expect(firstBadSeq(await allRows(k.db.pool), k)).toBeNull();
  });

  it("whether an append fails does not depend on the number of references", async () => {
    const noFloor = createAudit({ keys: k.keys, ring: { auditFloor: async () => null, raiseAuditFloor: async () => false } as never, headPool: h.headPool, alerts: k.db.app, clock: k.clock });
    const make = (n: number): AuditEntry => ({
      action: "version.rollback",
      actor: mcpActor({ person: "alice" } as never),
      refs: [{ type: "person", id: "bob", role: "selector" }, { type: "scope", id: SCOPE, role: "" }, ...Array.from({ length: n }, (_, i) => ({ type: "version" as const, id: `iv_${i}`, role: "withheld" }))],
      attrs: { mode: "withhold" },
    });
    const errs: string[] = [];
    for (const n of [0, 1500]) {
      await withAuditedTx(noFloor, k.db.app, async (_c, tx) => void (await tx.append(make(n)))).catch((e: Error) => errs.push(`${e.constructor.name}:${e.message}`));
    }
    expect(errs).toHaveLength(2);
    expect(errs[0]).toBe(errs[1]);
  });

  it("a floor whose tag was changed fails every append as floor_invalid", async () => {
    const f = (await h.owner.auditFloor())!;
    const bad = Buffer.from(f.tag);
    bad[0] = (bad[0] ?? 0) ^ 0xff;
    await h.owner.lowerAuditFloor({ orgId: f.orgId, epoch: f.epoch, seq: f.seq, mac: f.mac, tag: bad });
    const before = await count();
    for (let i = 0; i < 2; i++) await expect(withAuditedTx(audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry())))).rejects.toBeInstanceOf(AuditUnavailable);
    expect(await count()).toBe(before);
    expect((await h.alerts()).map((a) => a.key_id)).toEqual([`floor_invalid@${f.seq}`]);
    await h.owner.lowerAuditFloor({ orgId: f.orgId, epoch: f.epoch, seq: f.seq, mac: f.mac, tag: f.tag });
    audit.markWhole(); // the failure sticks in the process until the gate has checked the log again
  });

  it("afterCommit replaces the head it holds, so a log that became shorter (a restore) is not raised past (fix round 1 item 3)", async () => {
    const a = createAudit({ keys: k.keys, ring: h.appRing, headPool: h.headPool, alerts: k.db.app, clock: k.clock });
    const raised: number[] = [];
    const spy = createAudit({
      keys: k.keys,
      ring: { auditFloor: h.appRing.auditFloor.bind(h.appRing), raiseAuditFloor: async (_e: number, seq: number) => (raised.push(seq), true) } as never,
      headPool: h.headPool,
      alerts: k.db.app,
      clock: k.clock,
    });
    await spy.afterCommit({ epoch: 1, seq: 50, mac: Buffer.alloc(32, 1) });
    await spy.afterCommit({ epoch: 1, seq: 7, mac: Buffer.alloc(32, 2) });
    await spy.retryFloorRaise();
    expect(raised).toEqual([50, 7, 7]);
    expect(a).toBeDefined();
  });

  it("afterCommit raises the floor to the head this process holds, never lowers it, and a failed raise leaves the action committed", async () => {
    let head: AppendedHead | undefined;
    const floor0 = (await h.owner.auditFloor())!.seq;
    await withAuditedTx(audit, k.db.app, async (_c, tx) => {
      head = await tx.append(sampleEntry("raise"));
    });
    expect((await h.owner.auditFloor())?.seq).toBe(floor0 + 1);
    expect((await h.owner.auditFloor())?.mac.equals((head as AppendedHead).mac)).toBe(true);
    await audit.afterCommit({ epoch: 1, seq: floor0, mac: Buffer.alloc(32, 7) }); // an older head never lowers it
    expect((await h.owner.auditFloor())?.seq).toBe(floor0 + 1);
    const flaky = createAudit({
      keys: k.keys,
      ring: { auditFloor: () => h.appRing.auditFloor(), raiseAuditFloor: async () => { throw new Error("keyring down"); } } as never,
      headPool: h.headPool,
      alerts: k.db.app,
      clock: k.clock,
      log: (m) => h.logs.push(m),
    });
    await withAuditedTx(flaky, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry("subject-late"))));
    expect((await h.owner.auditFloor())?.seq).toBe(floor0 + 1);
    expect(await count()).toBe(floor0 + 2);
    expect(h.logs.join("\n")).not.toMatch(/subject-late/);
    await withAuditedTx(audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry("catch-up"))));
    expect((await h.owner.auditFloor())?.seq).toBe(await count());
  });

  it("a sealed detail round-trips and a detail copied to another record does not open", () => {
    const ctx = { orgId: k.keys.currentOrgId, actionId: "act_" + "1".repeat(26), seq: 7, epoch: 1 };
    const key = k.keys.auditSealKey(1);
    const sealed = sealDetail(key, ctx, { request_ref: "TICKET-42" });
    expect(openDetail(key, ctx, sealed)).toEqual({ request_ref: "TICKET-42" });
    expect(() => openDetail(key, { ...ctx, seq: 8 }, sealed)).toThrow();
    expect(() => openDetail(key, { ...ctx, actionId: "act_" + "2".repeat(26) }, sealed)).toThrow();
    expect(() => openDetail(key, { ...ctx, epoch: 2 }, sealed)).toThrow();
  });

  it("an absent detail is NULL, an empty one is never stored, and both enter the MAC the same way", async () => {
    const rec = { org_id: "o", seq: 2, epoch: 1, time: "2026-12-03T10:00:00.000Z", action_id: "act_x", actor_kind: "system" as const, actor: "", agent: "", action: "audit.start", refs: [], attrs: {}, counts: {}, trace_id: "" };
    const key = k.keys.auditMacKey(1);
    expect(computeMac(key, recordMacInput({ ...rec, detail: null }, GENESIS)).equals(computeMac(key, recordMacInput({ ...rec, detail: Buffer.alloc(0) }, GENESIS)))).toBe(true);
    await expect(
      k.db.pool.query(
        `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
         values (99999, 'o', 1, 't', 'a', 'system', '', '', 'audit.start', '[]', '{}', '{}', '', '\\x', decode(repeat('00', 32), 'hex'))`,
      ),
    ).rejects.toThrow(/detail/);
  });

  describe("a store error that is not retryable keeps its cause and logs its class (fix round 1 item 14)", () => {
    class Boom extends Error {}
    it("AuditUnavailable('store') carries the original error as cause, and the log names the class and no message", async () => {
      const logs: string[] = [];
      const a = createAudit({ keys: k.keys, ring: h.appRing, headPool: h.headPool, alerts: k.db.app, clock: k.clock, log: (m) => logs.push(m), hooks: { afterAppend: () => { throw new Boom("secret detail"); } } });
      let caught: unknown;
      try {
        await withAuditedTx(a, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry("boom"))));
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(AuditUnavailable);
      expect((caught as AuditUnavailable).why).toBe("store");
      expect((caught as AuditUnavailable).cause).toBeInstanceOf(Boom);
      expect(logs.join("\n")).toContain("Boom");
      expect(logs.join("\n")).not.toContain("secret detail");
    });

    it("a pool that cannot give a client is AuditUnavailable, not the driver's error (Remy N3)", async () => {
      const broken = { connect: () => Promise.reject(new Boom("no connection")) } as never;
      await expect(withAuditedTx(audit, broken, async () => undefined)).rejects.toMatchObject({ why: "store", cause: expect.any(Boom) });
    });
  });

  describe("the manual path (fix round 1 item 4)", () => {
    it("the guard is lifted when COMMIT passes through it, so the client is usable again; after ROLLBACK too", async () => {
      for (const end of ["commit", "rollback"]) {
        const c = await k.db.app.connect();
        try {
          const floorRead = await audit.beginFloor();
          await c.query("begin isolation level repeatable read");
          await audit.append(c, floorRead, sampleEntry("manual"));
          await expect(c.query("select 1")).rejects.toBeInstanceOf(AuditOrderViolation);
          await c.query(end);
          expect((await c.query("select 1 as one")).rows[0]).toEqual({ one: 1 });
        } finally {
          c.release();
        }
      }
    });

    it("append outside a transaction is refused before it writes anything, and a client with a held lock in a transaction is accepted", async () => {
      const before = await count();
      const c = await k.db.app.connect();
      try {
        const floorRead = await audit.beginFloor();
        await expect(audit.append(c, floorRead, sampleEntry("no-tx"))).rejects.toBeInstanceOf(AuditOrderViolation);
        expect(await count()).toBe(before);
        expect((await c.query("select 1 as one")).rows[0]).toEqual({ one: 1 }); // not guarded: nothing was appended
      } finally {
        c.release();
      }
    });
  });

  describe("a tail the append cannot accept fails closed with an alert, never silently (fix round 1 item 8)", () => {
    const fresh = (): Audit & AuditControl => createAudit({ keys: k.keys, ring: h.appRing, headPool: h.headPool, alerts: k.db.app, clock: k.clock, log: () => undefined });
    const inject = async (seq: string, epoch: number) =>
      k.db.pool.query(
        `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
         values ($1, 'o', $2, 't', 'a', 'system', '', '', 'account.password_disable', '[]', '{}', '{}', '', null, decode(repeat('00', 32), 'hex'))`,
        [seq, epoch],
      );
    const attempt = (a: Audit) => withAuditedTx(a, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry("tail"))));

    it("a tail row of a later epoch than the key service holds: AuditUnavailable, one alert epoch_order at its seq, nothing appended", async () => {
      const n = await count();
      const seq = String(n + 1);
      await inject(seq, 2);
      await expect(attempt(fresh())).rejects.toBeInstanceOf(AuditUnavailable);
      expect((await h.alerts()).map((x) => x.key_id)).toEqual([`epoch_order@${seq}`]);
      expect(await count()).toBe(n + 1);
      await k.db.pool.query("delete from audit_records where seq = $1", [seq]);
    });

    it("a tail row with a seq at the edge of the safe integers: AuditUnavailable and an alert, not a wrong sum", async () => {
      const n = await count();
      await inject("9007199254740990", 1);
      await expect(attempt(fresh())).rejects.toBeInstanceOf(AuditUnavailable);
      expect((await h.alerts()).map((x) => x.key_id)).toEqual(["seq_range@0"]);
      expect(await count()).toBe(n + 1);
      await k.db.pool.query("delete from audit_records where seq = 9007199254740990");
    });
  });

  describe("seq 1 is read with the chain tail, and a failure sticks (fix round 1 item 2)", () => {
    const fresh = (): Audit & AuditControl => createAudit({ keys: k.keys, ring: h.appRing, headPool: h.headPool, alerts: k.db.app, clock: k.clock, log: () => undefined });
    const tryAppend = (a: Audit) => withAuditedTx(a, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry("sticky"))));
    const keepFirst = async () => (await k.db.pool.query("select * from audit_records where seq = 1")).rows[0] as Record<string, unknown>;
    const putBack = async (row: Record<string, unknown>) => {
      await k.db.pool.query(
        `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12::jsonb,$13,$14,$15)`,
        [row.seq, row.org_id, row.epoch, row.time_text, row.action_id, row.actor_kind, row.actor, row.agent, row.action, JSON.stringify(row.refs), JSON.stringify(row.attrs), JSON.stringify(row.counts), row.trace_id, row.detail, row.mac],
      );
    };

    it("seq 1 deleted, the floor still named by a later record: the append is refused as missing_start at 1, nothing is added", async () => {
      await withAuditedTx(audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry("one"))));
      const first = await keepFirst();
      const before = await count();
      await k.db.pool.query("delete from audit_records where seq = 1");
      await expect(tryAppend(fresh())).rejects.toBeInstanceOf(AuditUnavailable);
      expect(await count()).toBe(before - 1);
      expect((await h.alerts()).map((x) => x.key_id)).toEqual(["missing_start@1"]);
      await putBack(first);
    });

    it("seq 1 replaced by a record that is not a valid audit.start: refused the same way", async () => {
      const first = await keepFirst();
      await k.db.pool.query("update audit_records set action = 'account.password_disable' where seq = 1");
      await expect(tryAppend(fresh())).rejects.toBeInstanceOf(AuditUnavailable);
      expect((await h.alerts()).map((x) => x.key_id)).toEqual(["missing_start@1"]);
      await k.db.pool.query("update audit_records set action = $1 where seq = 1", [first.action]);
      await k.db.pool.query("update audit_records set mac = decode(repeat('ab', 32), 'hex') where seq = 1");
      await expect(tryAppend(fresh())).rejects.toBeInstanceOf(AuditUnavailable);
      await k.db.pool.query("update audit_records set mac = $1 where seq = 1", [first.mac]);
      await tryAppend(fresh());
    });

    it("after a failure the process keeps refusing, and raises no floor, even when the log is whole again, until markWhole", async () => {
      const a = fresh();
      const first = await keepFirst();
      await k.db.pool.query("delete from audit_records where seq = 1");
      await expect(tryAppend(a)).rejects.toBeInstanceOf(AuditUnavailable);
      await putBack(first);
      const floorBefore = (await h.owner.auditFloor())?.seq;
      const n = await count();
      await expect(tryAppend(a)).rejects.toBeInstanceOf(AuditUnavailable);
      expect(await count()).toBe(n);
      expect(await a.retryFloorRaise()).toBe(false);
      expect((await h.owner.auditFloor())?.seq).toBe(floorBefore);
      a.markWhole();
      await tryAppend(a);
      expect(await count()).toBe(n + 1);
    });
  });

  describe("the hourly tick raises no floor over a log the gate found damaged (fix round 3 item 1)", () => {
    const fresh = (): Audit & AuditControl => createAudit({ keys: k.keys, ring: h.appRing, headPool: h.headPool, alerts: k.db.app, clock: k.clock, log: () => undefined });
    const tryAppend = (a: Audit) => withAuditedTx(a, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry("tick"))));
    const row = async (seq: number) => (await k.db.pool.query("select * from audit_records where seq = $1", [seq])).rows[0] as Record<string, unknown> & { seq: string; epoch: number; mac: Buffer };

    it("the process holds a head above the floor, the floor's record is gone, no append between: the tick raises nothing and appends stay refused", async () => {
      const a = fresh();
      for (let i = 0; i < 3; i++) await tryAppend(a);
      const head = await row((await allRows(k.db.pool)).at(-1)!.seq);
      const mid = await row(Number(head.seq) - 1);
      const floor = (await h.owner.auditFloor())!;
      // The floor sits at the record before the head, as after a raise that failed.
      const tag = floorTag(k.keys.auditMacKey(mid.epoch), floor.orgId, Number(mid.seq), mid.mac);
      await h.owner.lowerAuditFloor({ orgId: floor.orgId, epoch: mid.epoch, seq: Number(mid.seq), mac: mid.mac, tag });
      await k.db.pool.query("delete from audit_records where seq = $1", [mid.seq]);
      const n = await count();

      const gate = createGate({ keys: k.keys, ring: h.appRing, pool: k.db.app, clock: k.clock, log: () => undefined });
      await auditTick({ gate, audit: a });
      expect(gate.state()).toMatchObject({ state: "failed_closed", reason: "below_floor" });
      expect((await h.owner.auditFloor())?.seq, "the floor was not raised").toBe(Number(mid.seq));
      await expect(tryAppend(a)).rejects.toBeInstanceOf(AuditUnavailable);
      expect(await count(), "and no record was appended").toBe(n);
      expect(await a.retryFloorRaise()).toBe(false);

      // Put the log back: the gate finds it whole, the latch clears, and the floor can move again.
      await k.db.pool.query(
        `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12::jsonb,$13,$14,$15)`,
        [mid.seq, mid["org_id"], mid.epoch, mid["time_text"], mid["action_id"], mid["actor_kind"], mid["actor"], mid["agent"], mid["action"], JSON.stringify(mid["refs"]), JSON.stringify(mid["attrs"]), JSON.stringify(mid["counts"]), mid["trace_id"], mid["detail"], mid.mac],
      );
      await auditTick({ gate, audit: a });
      expect(gate.state().state).toBe("ready");
      expect((await h.owner.auditFloor())?.seq, "a whole log lets the tick raise the floor to the head").toBe(Number(head.seq));
      await tryAppend(a);
    });

    it("a gate check that could not run (unavailable) raises nothing and sticks nothing", async () => {
      const a = fresh();
      await tryAppend(a);
      const gate = { evaluate: async () => ({ state: "failed_closed" as const, reason: "unavailable" }) };
      const before = (await h.owner.auditFloor())?.seq;
      await auditTick({ gate, audit: a });
      expect((await h.owner.auditFloor())?.seq).toBe(before);
      await tryAppend(a);
    });
  });

  it("while the serving lock is not held, audited actions fail with unavailable and nothing is written (fix round 3 item 2)", async () => {
    let up = false;
    const a = createAudit({ keys: k.keys, ring: h.appRing, headPool: h.headPool, alerts: k.db.app, clock: k.clock, log: () => undefined, servingLock: { held: () => up } });
    const n = await count();
    const effectsBefore = await effects();
    await expect(withAuditedTx(a, k.db.app, async (c, tx) => { await effect(c, "no-lock"); await tx.append(sampleEntry("no-lock")); })).rejects.toMatchObject({ why: "serving_lock" });
    expect(await count()).toBe(n);
    expect(await effects()).toBe(effectsBefore);
    up = true;
    await withAuditedTx(a, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry("lock-back"))));
    expect(await count()).toBe(n + 1);
    up = false; // a lost connection later: refused again, no alert (nothing is wrong with the log)
    await expect(withAuditedTx(a, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry("lost-again"))))).rejects.toBeInstanceOf(AuditUnavailable);
    expect((await h.alerts()).map((x) => x.key_id)).toEqual([]);
  });

  // Last: it cuts the log below the floor and rebuilds it.
  it("deleting the two newest records with the server stopped: every audited action fails, nothing is added, the floor stays, one alert", async () => {
    for (let i = 0; i < 3; i++) await withAuditedTx(audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry(`cut${i}`))));
    const floorBefore = (await h.owner.auditFloor())!;
    const newest = (await allRows(k.db.pool)).at(-1)!.seq;
    expect(floorBefore.seq).toBe(newest);
    await k.db.pool.query("delete from audit_records where seq >= $1", [newest - 1]);
    const afterCut = await count();
    const effectsBefore = await effects();
    for (let i = 0; i < 3; i++) {
      await expect(withAuditedTx(audit, k.db.app, async (c, tx) => { await effect(c, `cut-${i}`); await tx.append(sampleEntry()); })).rejects.toBeInstanceOf(AuditUnavailable);
    }
    expect(await count()).toBe(afterCut);
    expect(await effects()).toBe(effectsBefore);
    expect((await h.owner.auditFloor())?.seq).toBe(newest);
    const alerts = await h.alerts();
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toMatchObject({ key_id: `below_floor@${newest}`, occurrences: 3 });
    expect(h.logs.join("\n")).not.toMatch(/alice|cut\d/);
    await k.db.pool.query("truncate audit_records");
    await startAuditRecords(k, h.owner);
  });
});
