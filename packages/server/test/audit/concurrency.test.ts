// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createPool } from "../../src/db/pool.js";
import { runtimeConfig } from "../../src/db/roles.js";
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

  it("20 concurrent actions on a main pool of 4, every third failing after its append, ten times over: every work runs once, no pool timeout", async () => {
    // A long connection timeout: on a loaded machine 20 actions queue behind one audit lock for longer than the default 2 s, which is load and not starvation.
    const small = createPool(runtimeConfig(k.db.cfg), { max: 4, connectionTimeoutMs: 60_000 });
    try {
      let committed = 0;
      let runs = 0;
      let n = 0;
      for (let round = 0; round < 10; round++) {
        const results = await Promise.allSettled(
          Array.from({ length: 20 }, (_, i) => {
            const id = n++;
            return withAuditedTx(h.audit, small, async (c, tx) => {
              runs++;
              await c.query("insert into audit_conc_effect (id) values ($1)", [`r${round}-${i}`]);
              await tx.append(sampleEntry(`p${round}-${i}`));
              if (id % 3 === 2) throw new Injected("after append");
            });
          }),
        );
        for (const r of results) if (r.status === "rejected") expect(r.reason, `rejected with ${String((r.reason as Error)?.message)}`).toBeInstanceOf(Injected);
        committed += results.filter((r) => r.status === "fulfilled").length;
      }
      expect(runs).toBe(200); // no work ran twice: a concurrent append is never a reason to retry
      expect(committed).toBe(200 - Math.floor((200 + 0) / 3));
      const rows = await allRows(k.db.pool);
      expect(rows).toHaveLength(1 + committed);
      expect(rows.map((r) => r.seq)).toEqual(Array.from({ length: rows.length }, (_, i) => i + 1));
      expect(firstBadSeq(rows, k)).toBeNull();
      expect(Number((await k.db.pool.query("select count(*) from audit_conc_effect")).rows[0].count)).toBe(committed);
      expect(await h.alerts()).toEqual([]);
    } finally {
      await small.end();
    }
  }, 180_000);

  it("a burst of 50 concurrent audited actions all commit on their first attempt", async () => {
    const before = (await allRows(k.db.pool)).length;
    let runs = 0;
    const results = await Promise.allSettled(
      Array.from({ length: 50 }, (_, i) =>
        withAuditedTx(h.audit, k.db.app, async (c, tx) => {
          runs++;
          await c.query("insert into audit_conc_effect (id) values ($1)", [`burst-${i}`]);
          await tx.append(sampleEntry(`burst${i}`));
        }),
      ),
    );
    expect(results.filter((r) => r.status === "rejected")).toEqual([]);
    expect(runs).toBe(50);
    const rows = await allRows(k.db.pool);
    expect(rows).toHaveLength(before + 50);
    expect(firstBadSeq(rows, k)).toBeNull();
    expect(await h.alerts()).toEqual([]);
  }, 180_000);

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
