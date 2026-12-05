// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createActors } from "../../src/audit/actor.js";
import { AuditUnavailable } from "../../src/audit/errors.js";
import { auditFirst, AuditSecondRecordMissing } from "../../src/audit/keyring-first.js";
import type { AuditEntry } from "../../src/audit/vocabulary.js";
import { allRows, sampleEntry, startAuditForTest, type AuditHarness } from "../helpers/audit.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

class Injected extends Error {}

const operator = () => createActors({ oi34: "A", userInfo: () => ({ username: "deploy" }) }).localOperatorActor();

/** `signing_key.rotate` by the local operator: the nearest real action whose first effect is outside the item store. */
const rotate = (actionId?: AuditEntry["actionId"]): AuditEntry => ({
  ...(actionId ? { actionId } : {}),
  action: "signing_key.rotate",
  actor: operator(),
  refs: [{ type: "signing_key", id: "kid-old", role: "retired" }],
  attrs: { reason: "precaution" },
});

describe("auditFirst: the record is committed before the change outside the item store (REQ-AUD-021)", () => {
  let k: Keyed;
  let h: AuditHarness;

  const recordsOf = async (actionId: string) => (await allRows(k.db.pool)).filter((r) => r.action_id === actionId);
  const keyLogOf = async (actionId: string) => (await h.owner.allKeyLog()).filter((e) => e.actionId === actionId);

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });
  beforeEach(async () => {
    await k.keys.tick();
    delete h.hooks.afterAppend;
  });

  it("commits the record, then runs the change with the action's ID; the key log entry of the change carries that ID and matches the record exactly", async () => {
    const seen: string[] = [];
    const r = await auditFirst({
      pool: k.db.app,
      audit: h.audit,
      entry: rotate(),
      change: async (actionId) => {
        seen.push(actionId);
        // The record is already committed when the change starts.
        expect((await recordsOf(actionId)).map((x) => x.action)).toEqual(["signing_key.rotate"]);
        // A synthetic keyring change: the log entry is written with the change and names the action.
        await h.appRing.log({ event: "signing_key_created", at: k.clock.now(), keyId: "kid-new", actionId });
        return "kid-new";
      },
    });
    expect(r.result).toBe("kid-new");
    expect(seen).toEqual([r.actionId]);
    const log = await keyLogOf(r.actionId);
    expect(log).toHaveLength(1);
    expect(log[0]).toMatchObject({ event: "signing_key_created", keyId: "kid-new", actionId: r.actionId });
    expect((await recordsOf(r.actionId)).map((x) => x.action)).toEqual(["signing_key.rotate"]);
  });

  it("(a) when the record cannot be appended the change is never started and nothing is recorded", async () => {
    let started = false;
    const before = (await allRows(k.db.pool)).length;
    h.hooks.afterAppend = () => {
      throw new Injected("append fails");
    };
    await expect(
      auditFirst({
        pool: k.db.app,
        audit: h.audit,
        entry: rotate(),
        change: async () => {
          started = true;
        },
      }),
    ).rejects.toBeInstanceOf(Error);
    delete h.hooks.afterAppend;
    expect(started).toBe(false);
    expect((await allRows(k.db.pool)).length).toBe(before);
  });

  it("(b) when the change fails an action.failed record with the same action_id and the action's name is appended, and the failure is rethrown", async () => {
    const id = h.audit.newActionId();
    await expect(
      auditFirst({
        pool: k.db.app,
        audit: h.audit,
        entry: rotate(id),
        change: async () => {
          throw new Injected("the keyring change fails");
        },
      }),
    ).rejects.toBeInstanceOf(Injected);
    const rows = await recordsOf(id);
    expect(rows.map((x) => x.action)).toEqual(["signing_key.rotate", "action.failed"]);
    expect(rows[1]?.attrs).toEqual({ failed_action: "signing_key.rotate" });
    expect(Number(rows[1]!.seq)).toBeGreaterThan(Number(rows[0]!.seq));
    expect(await keyLogOf(id)).toEqual([]);
  });

  it("when the store cannot be written after the failure, the change's own error is still the one thrown", async () => {
    const id = h.audit.newActionId();
    await expect(
      auditFirst({
        pool: k.db.app,
        audit: h.audit,
        entry: rotate(id),
        change: async () => {
          h.hooks.afterAppend = () => {
            throw new Injected("the store is gone");
          };
          throw new Injected("the keyring change fails");
        },
      }),
    ).rejects.toThrow("the keyring change fails");
    delete h.hooks.afterAppend;
    expect((await recordsOf(id)).map((x) => x.action)).toEqual(["signing_key.rotate"]);
  });

  it("(c) a stop between the record and the change leaves a record, no key log entry and no action.failed", async () => {
    let entered!: () => void;
    const hasEntered = new Promise<void>((res) => (entered = res));
    const id = h.audit.newActionId();
    // The change never returns: the process "stops" inside it.
    void auditFirst({
      pool: k.db.app,
      audit: h.audit,
      entry: rotate(id),
      change: () => {
        entered();
        return new Promise<never>(() => undefined);
      },
    });
    await hasEntered;
    expect((await recordsOf(id)).map((x) => x.action)).toEqual(["signing_key.rotate"]);
    expect(await keyLogOf(id)).toEqual([]);
  });

  it("a second record of the same action follows the change when it returns an identifier the first could not hold; it need not be consecutive", async () => {
    const id = h.audit.newActionId();
    const r = await auditFirst({
      pool: k.db.app,
      audit: h.audit,
      entry: rotate(id),
      change: async () => {
        // Another action commits between the first record and the second.
        await auditFirst({ pool: k.db.app, audit: h.audit, entry: sampleEntry("between"), change: async () => undefined });
        return "kid-new";
      },
      appendSecond: (kid) => ({
        action: "signing_key.rotate",
        actor: operator(),
        refs: [
          { type: "signing_key", id: "kid-old", role: "retired" },
          { type: "signing_key", id: kid, role: "new" },
        ],
        attrs: { reason: "precaution" },
      }),
    });
    expect(r.result).toBe("kid-new");
    const rows = await recordsOf(id);
    expect(rows).toHaveLength(2);
    expect(JSON.stringify(rows[1]?.refs)).toContain("kid-new");
    expect(Number(rows[1]!.seq) - Number(rows[0]!.seq)).toBeGreaterThan(1);
  });

  it("a failure of the second record after the change reports the action and the result, and the retry appends only the missing record: the change is not repeated (fix round 1 item 13)", async () => {
    let changes = 0;
    const input = (extra: object = {}) => ({
      pool: k.db.app,
      audit: h.audit,
      entry: rotate(),
      change: async () => {
        changes += 1;
        return "kid-new";
      },
      appendSecond: (kid: string): AuditEntry => ({
        action: "signing_key.rotate",
        actor: operator(),
        refs: [
          { type: "signing_key", id: "kid-old", role: "retired" },
          { type: "signing_key", id: kid, role: "new" },
        ],
        attrs: { reason: "precaution" },
      }),
      ...extra,
    });
    // The second append fails: the first record is committed and the change happened.
    let calls = 0;
    h.hooks.afterAppend = () => {
      calls += 1;
      if (calls === 2) throw new Injected();
    };
    let partial: unknown;
    try {
      await auditFirst(input());
    } catch (e) {
      partial = e;
    }
    delete h.hooks.afterAppend;
    expect(partial).toBeInstanceOf(AuditSecondRecordMissing);
    const { actionId, result } = partial as AuditSecondRecordMissing<string>;
    expect(result).toBe("kid-new");
    expect(changes).toBe(1);
    expect((await recordsOf(actionId)).map((r) => r.action)).toEqual(["signing_key.rotate"]);
    // The retry carries the identifier and the result: the first record is not written again, the change does not run again.
    const retried = await auditFirst(input({ resume: { actionId, result } }));
    expect(retried).toEqual({ actionId, result: "kid-new" });
    expect(changes).toBe(1);
    expect(await recordsOf(actionId)).toHaveLength(2);
    expect(JSON.stringify((await recordsOf(actionId))[1]?.refs)).toContain("kid-new");
  });

  it("a failed sign style action (signCall) writes no action.failed", async () => {
    const id = h.audit.newActionId();
    await expect(
      auditFirst({
        pool: k.db.app,
        audit: h.audit,
        entry: rotate(id),
        signCall: true,
        change: async () => {
          throw new Injected("sign fails");
        },
      }),
    ).rejects.toBeInstanceOf(Injected);
    expect((await recordsOf(id)).map((x) => x.action)).toEqual(["signing_key.rotate"]);
  });

  it("an audit failure of the first record is AuditUnavailable and the change does not run", async () => {
    let started = false;
    const dead = { ...h.audit, beginFloor: () => Promise.reject(new AuditUnavailable("floor_read")) };
    await expect(auditFirst({ pool: k.db.app, audit: dead, entry: rotate(), change: async () => void (started = true) })).rejects.toBeInstanceOf(AuditUnavailable);
    expect(started).toBe(false);
  });
});
