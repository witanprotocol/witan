// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AuditUnavailable } from "../../src/audit/errors.js";
import { withAuditedTx } from "../../src/audit/tx.js";
import { allRows, firstBadSeq, sampleEntry, startAuditForTest, type AuditHarness } from "../helpers/audit.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

class Injected extends Error {}

describe("concurrent audited actions (TC-AUD-002 shape, REPEATABLE READ)", () => {
  let k: Keyed;
  let h: AuditHarness;

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
    await k.db.pool.query("create table audit_conc_effect (id text primary key)");
    await k.db.pool.query("grant select, insert on audit_conc_effect to witan_app");
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });

  // The design (REPEATABLE READ, the lock taken inside append, at most 3 attempts) guarantees a burst of 3: the winner commits on attempt 1, the
  // next on attempt 2 and the last on attempt 3. The plan's 20 at once cannot succeed (reported to Cora): see the next test.
  it("bursts of 3 concurrent actions with disjoint effect rows, every third failing after its append, thirty times over", async () => {
    let committed = 0;
    let n = 0;
    for (let round = 0; round < 30; round++) {
      const results = await Promise.allSettled(
        Array.from({ length: 3 }, (_, i) => {
          const id = n++;
          return withAuditedTx(h.audit, k.db.app, async (c, tx) => {
            await c.query("insert into audit_conc_effect (id) values ($1)", [`r${round}-${i}`]);
            await tx.append(sampleEntry(`p${round}-${i}`));
            if (id % 3 === 2) throw new Injected("after append");
          });
        }),
      );
      for (const r of results) if (r.status === "rejected") expect(r.reason).toBeInstanceOf(Injected);
      committed += results.filter((r) => r.status === "fulfilled").length;
    }
    expect(committed).toBe(60);
    const rows = await allRows(k.db.pool);
    expect(rows).toHaveLength(1 + 60); // audit.start and exactly the records of the committed actions
    expect(rows.map((r) => r.seq)).toEqual(Array.from({ length: rows.length }, (_, i) => i + 1));
    expect(firstBadSeq(rows, k)).toBeNull();
    expect(Number((await k.db.pool.query("select count(*) from audit_conc_effect")).rows[0].count)).toBe(60);
    expect(await h.alerts()).toEqual([]);
  }, 120_000);

  it("a burst larger than the retry bound may end in unavailable, and never in a duplicate, a gap, a broken chain, an orphan effect or an alert", async () => {
    const before = (await allRows(k.db.pool)).length;
    const results = await Promise.allSettled(
      Array.from({ length: 20 }, (_, i) =>
        withAuditedTx(h.audit, k.db.app, async (c, tx) => {
          await c.query("insert into audit_conc_effect (id) values ($1)", [`burst-${i}`]);
          await tx.append(sampleEntry(`burst${i}`));
        }),
      ),
    );
    const ok = results.filter((r) => r.status === "fulfilled").length;
    for (const r of results) if (r.status === "rejected") expect(r.reason).toBeInstanceOf(AuditUnavailable);
    expect(ok).toBeGreaterThanOrEqual(3);
    const rows = await allRows(k.db.pool);
    expect(rows).toHaveLength(before + ok);
    expect(rows.map((r) => r.seq)).toEqual(Array.from({ length: rows.length }, (_, i) => i + 1));
    expect(firstBadSeq(rows, k)).toBeNull();
    expect(Number((await k.db.pool.query("select count(*) from audit_conc_effect where id like 'burst-%'")).rows[0].count)).toBe(ok);
    expect(await h.alerts()).toEqual([]);
  }, 120_000);

  it("a transaction held after its seq is assigned makes the next one wait on the audit lock and chain to it", async () => {
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    let assigned!: () => void;
    const assignedSeen = new Promise<void>((r) => (assigned = r));
    h.hooks.afterSeqAssigned = async () => {
      h.hooks.afterSeqAssigned = undefined; // only the first one is held
      assigned();
      await held;
    };
    const first = withAuditedTx(h.audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry("held"))));
    await assignedSeen;
    const second = withAuditedTx(h.audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry("waiter"))));
    let waiting = 0;
    for (let i = 0; i < 100 && waiting === 0; i++) {
      waiting = Number((await k.db.pool.query("select count(*) from pg_locks where locktype = 'advisory' and not granted")).rows[0].count);
      if (waiting === 0) await new Promise((r) => setTimeout(r, 50));
    }
    expect(waiting).toBe(1);
    release();
    await Promise.all([first, second]);
    const rows = await allRows(k.db.pool);
    expect(firstBadSeq(rows, k)).toBeNull();
    expect(rows.at(-2)?.refs[0]?.[1]).toBe("held");
    expect(rows.at(-1)?.refs[0]?.[1]).toBe("waiter");
  });
});
