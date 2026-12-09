// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createScheduledVerifier, type ScheduledVerifier } from "../../src/audit/scheduled-verify.js";
import { allRows, sampleEntry, startAuditForTest, type AuditHarness } from "../helpers/audit.js";
import { withAuditedTx } from "../../src/audit/tx.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

const DAY_MINUTES = 24 * 60;

describe("the server's own verification (REQ-AUD-043)", () => {
  let k: Keyed;
  let h: AuditHarness;
  let v: ScheduledVerifier;
  let logs: string[];

  const make = (over: Partial<Parameters<typeof createScheduledVerifier>[0]> = {}) =>
    createScheduledVerifier({ keys: k.keys, ring: h.appRing, pool: k.db.app, clock: k.clock, log: (m) => logs.push(m), ...over });
  const state = async () => ({ records: await allRows(k.db.pool), floor: await h.owner.auditFloor() });

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
    for (let i = 0; i < 5; i++) await withAuditedTx(h.audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry(`canary-subject-${i}`))));
    await k.db.pool.query("create table audit_copy as table audit_records");
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });
  beforeEach(async () => {
    await k.db.pool.query("truncate audit_records");
    await k.db.pool.query("insert into audit_records select * from audit_copy");
    await settleAllAlerts();
    await k.db.pool.query("delete from integrity_alerts where kind = 'audit_chain'");
    logs = [];
    v = make();
  });

  it("an intact chain: the result is kept, no alert, no log line, nothing changed", async () => {
    const before = await state();
    const r = await v.run();
    expect(r).toMatchObject({ result: "intact", records_checked: 6 });
    expect(v.last()?.result).toEqual(r);
    expect(await h.alerts()).toEqual([]);
    expect(logs).toEqual([]);
    expect(await state()).toEqual(before);
  });

  it("a broken chain raises the content-free integrity alert naming the first broken seq and the reason, and nothing else", async () => {
    await k.db.pool.query("update audit_records set actor = 'secret-actor-name' where seq = 3");
    const r = await v.run();
    expect(r).toMatchObject({ result: "broken", first_failure: { seq: 3, reason: "mac_mismatch" } });
    expect((await h.alerts()).map((a) => a.seq)).toEqual(["3"]);
    expect(logs.join("\n")).toMatch(/mac_mismatch/);
    expect(logs.join("\n")).not.toMatch(/secret-actor-name|canary-subject/);
    await v.run();
    expect((await h.alerts())[0]?.occurrences).toBe(2);
  });

  it("a key service that does not serve gives an error result, a log line and no alert (never intact or broken)", async () => {
    const down = make({ keys: { ...k.keys, serving: () => false, setupPending: () => false } as never });
    expect(await down.run()).toEqual({ result: "error", records_checked: 0, error: "key_service_unavailable" });
    expect(await h.alerts()).toEqual([]);
    expect(logs.join("\n")).toMatch(/could not run/);
  });

  it("while setup is pending there is nothing to verify: no run, no result, no log line", async () => {
    const pending = make({ keys: { ...k.keys, serving: () => false, setupPending: () => true } as never });
    expect(await pending.run()).toBeNull();
    expect(pending.last()).toBeNull();
    expect(logs).toEqual([]);
  });

  it("a database that cannot be read is logged and never throws out of the schedule", async () => {
    const broken = make({ pool: { connect: async () => Promise.reject(new Error("connection refused")) } as never });
    await expect(broken.run()).resolves.toBeNull();
    expect(logs.join("\n")).toMatch(/could not run/);
    expect(await h.alerts()).toEqual([]);
  });

  it("maybeRun follows the injected clock: the first call runs, one within 24 hours does not, one after does", async () => {
    expect(await v.maybeRun()).toBe(true);
    k.clock.advanceMinutes(DAY_MINUTES - 1);
    await k.keys.tick(); // the server's timer keeps the key fresh; a day on a manual clock would lapse its 15-minute window
    expect(await v.maybeRun()).toBe(false);
    k.clock.advanceMinutes(2);
    await k.keys.tick();
    expect(await v.maybeRun()).toBe(true);
    expect(v.last()?.at.getTime()).toBe(k.clock.now().getTime());
  });

  it("a run that was pending, or could not run, does not count as the day's verification: the next tick tries again", async () => {
    const pending = make({ keys: { ...k.keys, serving: () => false, setupPending: () => true } as never });
    expect(await pending.maybeRun()).toBe(false);
    expect(await pending.maybeRun()).toBe(false);
    const down = make({ keys: { ...k.keys, serving: () => false, setupPending: () => false } as never });
    expect(await down.maybeRun()).toBe(false);
    expect(await down.maybeRun()).toBe(false);
    expect(logs.filter((l) => /could not run/.test(l)).length).toBe(2);
  });

  it("idle waits for a run in flight", async () => {
    const p = v.run();
    await v.idle();
    expect(v.last()).not.toBeNull();
    await p;
  });
});
