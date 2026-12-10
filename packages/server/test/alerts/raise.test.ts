// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one alert entry point (REQ-CRYPT-130 items 3 and 8, plan Task 5): the caller never waits for the write and never sees it fail; the first occurrence
// of a period is written at once, later ones are counted and written at the period's end or at shutdown; and nothing in `src/` writes the alert table
// except through `witan_alert_raise` and `witan_alert_expire`.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { closeAlerts, raiseAlert, settleAlerts } from "../../src/alerts/raise.js";
import { ALERT_COUNT_MAX, setAlertWriteStep } from "../../src/alerts/queue.js";
import { StepFaults } from "../../src/test-seam/faults.js";
import { ManualClock } from "../helpers/keys.js";

interface Call {
  args: unknown[];
}
/** A pool whose query resolves only when told to: shows that the caller does not wait for it. */
function fakePool(opts: { fail?: boolean; inserted?: boolean } = {}) {
  const calls: Call[] = [];
  const release: Array<() => void> = [];
  const pool = {
    query: (_sql: string, args: unknown[]) => {
      calls.push({ args });
      return new Promise((resolve, reject) => {
        release.push(() => (opts.fail ? reject(new Error("write failed")) : resolve({ rows: [{ inserted: opts.inserted ?? true }] })));
      });
    },
  };
  return { pool: pool as never, calls, releaseAll: () => release.splice(0).forEach((f) => f()) };
}
const item = { kind: "item_auth_failed" as const, subject: { type: "item" as const, operatorRef: "dek-1" } };

describe("raiseAlert", () => {
  it("returns before the write finishes, and a failing write changes nothing for the caller", async () => {
    const slow = fakePool();
    const clock = new ManualClock();
    const started = Date.now();
    expect(raiseAlert({ pool: slow.pool, clock }, item)).toBeUndefined();
    expect(Date.now() - started).toBeLessThan(50);
    expect(slow.calls).toHaveLength(1);
    slow.releaseAll();
    await closeAlerts(slow.pool);

    const failing = fakePool({ fail: true });
    expect(() => raiseAlert({ pool: failing.pool, clock }, item)).not.toThrow();
    failing.releaseAll();
    await expect(closeAlerts(failing.pool)).resolves.toBeUndefined();
  });

  it("the seam's alert_before_write hold (test build only) stops the write, never the caller; the write goes on at the release (plan Task 23)", async () => {
    const slow = fakePool();
    const steps = new StepFaults();
    setAlertWriteStep(() => steps.hook("alert_before_write"));
    try {
      steps.arm("alert_before_write", "hold");
      expect(raiseAlert({ pool: slow.pool, clock: new ManualClock() }, item)).toBeUndefined();
      await new Promise((r) => setTimeout(r, 20));
      expect(slow.calls).toHaveLength(0);
      expect(steps.release("alert_before_write")).toBe(true);
      await new Promise((r) => setTimeout(r, 20));
      expect(slow.calls).toHaveLength(1);
      slow.releaseAll();
      await closeAlerts(slow.pool);
    } finally {
      setAlertWriteStep(undefined);
    }
  });

  it("writes the first occurrence at once and 100 occurrences in one period with at most two writes, counting 100", async () => {
    const f = fakePool();
    const clock = new ManualClock();
    for (let i = 0; i < 100; i++) raiseAlert({ pool: f.pool, clock }, item);
    expect(f.calls).toHaveLength(1);
    expect(f.calls[0]?.args.slice(0, 5)).toEqual(["item_auth_failed", "item", null, "dek-1", 1]);
    f.releaseAll();
    const settled = settleAlerts(f.pool);
    await Promise.resolve();
    f.releaseAll();
    await settled;
    expect(f.calls).toHaveLength(2);
    expect(f.calls[1]?.args[4]).toBe(99);
    await closeAlerts(f.pool);
  });

  it("starts a new period's first write at once and flushes the earlier period's count; caps a count at the function's maximum", async () => {
    const f = fakePool();
    const clock = new ManualClock();
    raiseAlert({ pool: f.pool, clock }, item);
    raiseAlert({ pool: f.pool, clock }, item);
    clock.advanceMinutes(61);
    raiseAlert({ pool: f.pool, clock }, item);
    // The first of period 1, the count of period 1, the first of period 2.
    expect(f.calls.map((c) => c.args[4])).toEqual([1, 1, 1]);
    f.releaseAll();
    await closeAlerts(f.pool);
    expect(ALERT_COUNT_MAX).toBe(1_000_000);
  });

  it("runs onFirst once for the period's first occurrence, whether or not the write made a new row or succeeded (REQ-CRYPT-044)", async () => {
    const clock = new ManualClock();
    for (const opts of [{ inserted: true }, { inserted: false }, { fail: true }]) {
      const f = fakePool(opts);
      let ran = 0;
      raiseAlert({ pool: f.pool, clock }, item, () => ran++);
      raiseAlert({ pool: f.pool, clock }, item, () => ran++);
      f.releaseAll();
      const closing = closeAlerts(f.pool); // writes the counted second occurrence, which runs no onFirst
      f.releaseAll();
      await closing;
      expect(ran, JSON.stringify(opts)).toBe(1);
    }
  });

  it("keeps a person subject and never a reader; a version alert carries its reference only as the operator reference", () => {
    const f = fakePool();
    const clock = new ManualClock();
    raiseAlert({ pool: f.pool, clock }, { kind: "passkey_counter", subject: { type: "person", handle: "usr_a" as never } });
    raiseAlert({ pool: f.pool, clock }, { kind: "status_scope", subject: { type: "item", operatorRef: "iv_1" } });
    raiseAlert({ pool: f.pool, clock }, { kind: "audit_chain", subject: { type: "audit_seq", seq: 7 } });
    expect(f.calls.map((c) => c.args.slice(0, 4))).toEqual([
      ["passkey_counter", "person", "usr_a", null],
      ["status_scope", "item", null, "iv_1"],
      ["audit_chain", "audit_seq", "7", null],
    ]);
    f.releaseAll();
  });
});

describe("the alert table's writers", () => {
  const files = (dir: string): string[] =>
    readdirSync(dir).flatMap((n) => {
      const p = join(dir, n);
      return statSync(p).isDirectory() ? files(p) : p.endsWith(".ts") ? [p] : [];
    });

  it("no statement in src/ inserts, updates, deletes or truncates integrity_alerts: every writer goes through the two functions", () => {
    const src = new URL("../../src", import.meta.url).pathname;
    const offenders = files(src).filter((p) => /\b(insert\s+into|update|delete\s+from|truncate)\s+(public\.)?integrity_alerts\b/i.test(readFileSync(p, "utf8")));
    // The one exception: the test seam's alert tamper (test build only, plan Task 23) tries an update and a delete as the serving role to show that the
    // database refuses them; test-seam-tamper.test.ts asserts the refusal, so it never writes. And the upgrade's checks before any migration of this release:
    // they run with the owner's rights on the earlier release's alert table, which migration 0065 turns into this one (seal.test.ts, TC-CRYPT-035 (i)).
    expect(offenders.map((p) => p.slice(src.length + 1)).sort()).toEqual(["test-seam/tamper.ts", "upgrade/gate.ts"]);
    const callers = files(src).filter((p) => readFileSync(p, "utf8").includes("witan_alert_raise("));
    expect(callers.map((p) => p.slice(src.length + 1)).sort()).toEqual(["alerts/queue.ts", "alerts/raise.ts"]);
  });
});
