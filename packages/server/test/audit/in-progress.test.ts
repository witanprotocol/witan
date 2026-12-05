// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { pageActor } from "../../src/audit/actor.js";
import { AuditOrderViolation } from "../../src/audit/errors.js";
import { advance, createInProgress, InProgressMisuse, markInProgress, type InProgress, type ResumeRow } from "../../src/audit/in-progress.js";
import { createResumeLoop } from "../../src/audit/resume-loop.js";
import { withAuditedTx } from "../../src/audit/tx.js";
import type { AuditEntry } from "../../src/audit/vocabulary.js";
import { allRows, startAuditForTest, type AuditHarness } from "../helpers/audit.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

const SUBJECT = "hndl_subject";

/** A synthetic erasure: the real ones are slice 5. Its first record is `person.erase`; its effects are rows of a test table, one per step. */
const erase = (subject = SUBJECT, actionId?: AuditEntry["actionId"]): AuditEntry => ({
  ...(actionId ? { actionId } : {}),
  action: "person.erase",
  actor: pageActor({ handle: subject, kind: "full" } as never),
  refs: [{ type: "person", id: subject, role: "subject" }],
});

describe("actions in progress (REQ-AUD-020 item 5)", () => {
  let k: Keyed;
  let h: AuditHarness;
  let logs: string[];
  let failStep: number | null;
  let ip: InProgress;

  const rowOf = async (actionId: string) => (await k.db.pool.query("select * from actions_in_progress where action_id = $1", [actionId])).rows[0];
  const effects = async () => (await k.db.pool.query("select action_id, step from erase_effects order by action_id, step")).rows;

  /** A resumer with the shape slice 5 will give the real ones: idempotent steps, each recorded once, advancing the row as it goes. */
  const resumer = async (row: ResumeRow): Promise<void> => {
    for (const step of [1, 2]) {
      if (row.step >= step) continue;
      if (failStep === step) throw new Error("injected");
      await k.db.pool.query("insert into erase_effects (action_id, step) values ($1, $2) on conflict do nothing", [row.actionId, step]);
      await advance(k.db.app, row.actionId, step, step === 2 ? "complete" : "running");
    }
  };

  async function startErasure(subject = SUBJECT): Promise<string> {
    const actionId = h.audit.newActionId();
    await withAuditedTx(h.audit, k.db.app, async (c, tx) => {
      await markInProgress(tx, c, { actionId, kind: "person.erase", subjectHandle: subject });
      await tx.append(erase(subject, actionId));
    });
    return actionId;
  }

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
    await k.db.pool.query("create table erase_effects (action_id text, step int, primary key (action_id, step))");
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });
  beforeEach(async () => {
    await k.keys.tick(); // an earlier test moved the clock by hours: the key service must serve again
    await k.db.pool.query("truncate actions_in_progress, erase_effects");
    logs = [];
    failStep = null;
    ip = createInProgress({ pool: k.db.app, log: (m) => logs.push(m) });
    ip.registerResumer("person.erase", resumer);
  });

  it("the transaction of the first record also marks the action in progress; a rolled back one leaves neither", async () => {
    const id = await startErasure();
    expect(await rowOf(id)).toMatchObject({ action_id: id, kind: "person.erase", subject_handle: SUBJECT, step: 0, state: "running" });
    expect((await allRows(k.db.pool)).filter((r) => r.action_id === id).map((r) => r.action)).toEqual(["person.erase"]);

    const lost = h.audit.newActionId();
    await expect(
      withAuditedTx(h.audit, k.db.app, async (c, tx) => {
        await markInProgress(tx, c, { actionId: lost, kind: "person.erase", subjectHandle: SUBJECT });
        await tx.append(erase(SUBJECT, lost));
        throw new Error("the transaction does not commit");
      }),
    ).rejects.toThrow("does not commit");
    expect(await rowOf(lost)).toBeUndefined();
    expect((await allRows(k.db.pool)).some((r) => r.action_id === lost)).toBe(false);
  });

  it("markInProgress refuses a client other than the one the record is appended on, and any call after the append", async () => {
    const other = await k.db.app.connect();
    try {
      await expect(
        withAuditedTx(h.audit, k.db.app, async (c, tx) => {
          await expect(markInProgress(tx, other, { actionId: tx.newActionId(), kind: "person.erase", subjectHandle: SUBJECT })).rejects.toBeInstanceOf(InProgressMisuse);
          expect(c).not.toBe(other);
          throw new Error("done");
        }),
      ).rejects.toThrow("done");
    } finally {
      other.release();
    }
    await expect(
      withAuditedTx(h.audit, k.db.app, async (c, tx) => {
        const actionId = tx.newActionId();
        await tx.append(erase(SUBJECT, actionId));
        await markInProgress(tx, c, { actionId, kind: "person.erase", subjectHandle: SUBJECT });
      }),
    ).rejects.toBeInstanceOf(AuditOrderViolation);
    expect((await k.db.pool.query("select count(*)::int as n from actions_in_progress")).rows[0].n).toBe(0);
  });

  it("a stop after step 1 is completed by the next startup, before a request is served; every step ran once", async () => {
    const id = await startErasure();
    failStep = 2;
    await createResumeLoop({ inProgress: ip, keys: k.keys, clock: k.clock, log: (m) => logs.push(m) }).startup(); // the process "stops" here: step 1 done, step 2 failed
    expect(await rowOf(id)).toMatchObject({ step: 1, state: "running" });
    expect(await effects()).toEqual([{ action_id: id, step: 1 }]);

    failStep = null;
    const next = createInProgress({ pool: k.db.app, log: (m) => logs.push(m) });
    next.registerResumer("person.erase", resumer);
    await createResumeLoop({ inProgress: next, keys: k.keys, clock: k.clock, log: (m) => logs.push(m) }).startup();
    expect(await rowOf(id)).toMatchObject({ step: 2, state: "complete" });
    expect(await effects()).toEqual([
      { action_id: id, step: 1 },
      { action_id: id, step: 2 },
    ]);
  });

  it("the hourly tick resumes an action whose resumer failed at startup, and does nothing within the hour", async () => {
    const id = await startErasure();
    failStep = 1;
    const loop = createResumeLoop({ inProgress: ip, keys: k.keys, clock: k.clock, log: (m) => logs.push(m) });
    await loop.startup();
    expect(await rowOf(id)).toMatchObject({ step: 0, state: "running" });
    failStep = null;
    k.clock.advanceMinutes(30);
    await k.keys.tick();
    expect(await loop.maybeRun()).toBe(false);
    expect(await rowOf(id)).toMatchObject({ step: 0, state: "running" });
    k.clock.advanceMinutes(31);
    await k.keys.tick();
    expect(await loop.maybeRun()).toBe(true);
    expect(await rowOf(id)).toMatchObject({ step: 2, state: "complete" });
  });

  it("nothing runs while the key service does not serve", async () => {
    const id = await startErasure();
    const loop = createResumeLoop({ inProgress: ip, keys: { serving: () => false }, clock: k.clock, log: (m) => logs.push(m) });
    await loop.startup();
    k.clock.advanceMinutes(120);
    expect(await loop.maybeRun()).toBe(false);
    expect(await rowOf(id)).toMatchObject({ step: 0, state: "running" });
  });

  it("every step is idempotent: a second resume has no further effect, overlapping resumes run once, a row put back repeats a step without doubling it", async () => {
    const a = await startErasure("hndl_a");
    const b = await startErasure("hndl_b");
    await Promise.all([ip.resumeAll(), ip.resumeAll()]);
    await ip.resumeAll();
    expect(await effects()).toEqual(
      [a, b]
        .sort()
        .flatMap((id) => [
          { action_id: id, step: 1 },
          { action_id: id, step: 2 },
        ]),
    );
    // A crash after the effect and before the advance: the row is behind the effect, and the step runs again.
    await k.db.pool.query("alter table actions_in_progress disable trigger actions_in_progress_forward_only");
    await k.db.pool.query("update actions_in_progress set step = 0, state = 'running' where action_id = $1", [a]);
    await k.db.pool.query("alter table actions_in_progress enable trigger actions_in_progress_forward_only");
    await ip.resumeAll();
    expect((await effects()).length).toBe(4);
    expect(await rowOf(a)).toMatchObject({ step: 2, state: "complete" });
  });

  it("state and step only move forward, for every role: a complete row never runs again, and a step never goes back (fix round 1 item 9)", async () => {
    const id = await startErasure("hndl_fwd");
    await k.db.app.query("update actions_in_progress set step = 2 where action_id = $1", [id]);
    await expect(k.db.app.query("update actions_in_progress set step = 1 where action_id = $1", [id])).rejects.toThrow(/forward/);
    await expect(k.db.pool.query("update actions_in_progress set step = 0 where action_id = $1", [id])).rejects.toThrow(/forward/);
    await k.db.app.query("update actions_in_progress set state = 'complete' where action_id = $1", [id]);
    await expect(k.db.app.query("update actions_in_progress set state = 'running' where action_id = $1", [id])).rejects.toThrow(/forward/);
    await expect(k.db.pool.query("update actions_in_progress set state = 'running' where action_id = $1", [id])).rejects.toThrow(/forward/);
    expect(await rowOf(id)).toMatchObject({ step: 2, state: "complete" });
  });

  it("a resumer that fails leaves the row and is logged by action ID only, the others still run, and no action.failed is written", async () => {
    const bad = await startErasure("hndl_bad");
    const good = await startErasure("hndl_good");
    ip = createInProgress({ pool: k.db.app, log: (m) => logs.push(m) });
    ip.registerResumer("person.erase", async (row) => {
      if (row.subjectHandle === "hndl_bad") throw new Error("injected hndl_bad");
      await resumer(row);
    });
    expect(await ip.resumeAll()).toEqual({ resumed: 1, failed: 1 });
    expect(await rowOf(bad)).toMatchObject({ state: "running" });
    expect(await rowOf(good)).toMatchObject({ state: "complete" });
    expect(logs.join("\n")).toContain(bad);
    expect(logs.join("\n")).not.toMatch(/hndl_bad|hndl_good|injected/);
    expect((await allRows(k.db.pool)).some((x) => x.action === "action.failed")).toBe(false);
  });

  it("a row of a kind nobody resumes stays, and is logged", async () => {
    const id = await startErasure();
    await k.db.pool.query("update actions_in_progress set kind = 'version.delete' where action_id = $1", [id]);
    expect(await ip.resumeAll()).toEqual({ resumed: 0, failed: 1 });
    expect(await rowOf(id)).toMatchObject({ state: "running" });
    expect(logs.join("\n")).toMatch(/no resumer/);
  });

  it("a complete action never changes again", async () => {
    const id = await startErasure();
    await advance(k.db.app, id, 2, "complete");
    await advance(k.db.app, id, 1, "running");
    await advance(k.db.app, id, 3, "running");
    expect(await rowOf(id)).toMatchObject({ step: 2, state: "complete" });
  });

  it("the grants: the app role reads, inserts and advances step, state and updated_at only; no delete; the indexer has nothing", async () => {
    const id = await startErasure();
    await expect(k.db.app.query("delete from actions_in_progress")).rejects.toThrow(/permission denied/);
    await expect(k.db.app.query("update actions_in_progress set kind = 'x' where action_id = $1", [id])).rejects.toThrow(/permission denied/);
    await expect(k.db.app.query("update actions_in_progress set subject_handle = 'x' where action_id = $1", [id])).rejects.toThrow(/permission denied/);
    await expect(k.db.app.query("update actions_in_progress set step = 1 where action_id = $1", [id])).resolves.toBeDefined();
    const priv = await k.db.pool.query("select has_table_privilege('witan_indexer', 'actions_in_progress', 'select') as s, has_table_privilege('witan_indexer', 'actions_in_progress', 'insert') as i");
    expect(priv.rows[0]).toEqual({ s: false, i: false });
  });
});
