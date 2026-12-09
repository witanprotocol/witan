// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { recoverSignin } from "../../src/accounts/recover.js";
import { newRecoverySet } from "../../src/accounts/recovery.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { setTestPassword } from "../helpers/accounts.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

// REQ-CRYPT-128 item 6: the first successful open of a record whose floor is behind it raises the floor before the answer, on every path, also when the open
// is made on the transaction of a verification (the step-up, the second step of the sign-in, a passkey assertion). Sol S3, Cass I-F5.
describe("the floor catch-up on a verification's own transaction", () => {
  let w: FactorWorld;
  let kr: pg.Client;
  const floorOf = async (h: string): Promise<number> => Number((await kr.query<{ floor: string }>("select floor from record_floors where person_handle = $1", [h])).rows[0]?.floor ?? 0);
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    kr = new pg.Client({ connectionString: w.k.db.cfg.keyringDatabaseUrl });
    await kr.connect();
  });
  afterAll(async () => {
    await kr.end();
    await w.stop();
  });

  it("a step-up code that verifies on its own transaction raises a floor that a failed raise left behind, before the answer", async () => {
    const name = uniq("floor");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    w.clock.advance(30);
    const b = w.browser();
    expect((await b.signin(name, PASSWORD, { code: w.code(secret) })).statusCode).toBe(303);
    await b.req("GET", "/stepup"); // the anti-forgery cookie; this open runs on its own transaction and has nothing to catch up yet
    // A change commits and its floor raise fails (a keyring blip): the record is one generation above its floor.
    const before = await floorOf(h);
    const raise = vi.spyOn(w.ring, "raiseFloor").mockRejectedValueOnce(new Error("keyring blip"));
    const changed = await w.store.changeRecord(h, (rec) => void (rec.totp = { secret }));
    raise.mockRestore();
    expect(changed.kind).toBe("ok");
    expect(await floorOf(h), "the failed raise left the floor behind").toBe(before);
    w.clock.advance(30);
    const step = await b.req("POST", "/stepup", { code: w.code(secret) });
    expect(step.statusCode).toBe(303);
    expect(await floorOf(h), "the floor caught up before the step-up answered").toBe(before + 1);
  });

  // BP-43 (Sol round 2, finding 1): the locked open of a recovery attempt raises the floor on every exit, the rollback of a stale password epoch included.
  // No test step opens the record between the change and the recovery: the generation is read from the row, so only the recovery can catch the floor up.
  it.each([
    { exit: "a stale password epoch (rolled back)", stale: true, code: "wrong" as const, answer: "wrong" },
    { exit: "a wrong code (committed)", stale: false, code: "wrong" as const, answer: "wrong" },
    { exit: "the right code (committed)", stale: false, code: "right" as const, answer: "ok" },
  ])("a recovery answered after $exit leaves the floor at the committed record, and the superseded record no longer opens", async ({ stale, code, answer }) => {
    const name = uniq("recfloor");
    const h = (await w.mkUser(name)) as PersonHandle;
    await w.bindTotp(h);
    const set = newRecoverySet(h);
    expect((await w.store.changeRecord(h, (rec) => void (rec.recoveryHashes = set.hashes))).kind).toBe("ok");
    const opened = await w.store.openRecord(h);
    if (opened.kind !== "ok") throw new Error(opened.kind);
    const verifiedEpoch = opened.record.passwordEpoch as number; // the epoch a sign-in with PASSWORD verified, before the change below
    const pool = w.k.db.pool;
    const row = async () => (await pool.query<{ generation: string; person_key_version: number; sealed: Buffer }>("select generation, person_key_version, sealed from account_records where person_handle = $1", [h])).rows[0] as { generation: string; person_key_version: number; sealed: Buffer };
    const superseded = await row();
    // A password change commits and its floor raise fails: the record is one generation above its floor.
    const raise = vi.spyOn(w.ring, "raiseFloor").mockRejectedValueOnce(new Error("keyring blip"));
    await setTestPassword(w.store, h, "a password changed in parallel");
    raise.mockRestore();
    expect(await floorOf(h), "the failed raise left the floor behind").toBe(Number(superseded.generation));
    const out = await recoverSignin({ store: w.store, guard: w.guard, sessions: w.sessions, audit: w.audit.audit, clock: w.clock }, h, code === "right" ? (set.codes[0] as string) : (newRecoverySet(h).codes[0] as string), {
      verifiedEpoch: stale ? verifiedEpoch : verifiedEpoch + 1,
    });
    expect(out.kind).toBe(answer);
    expect(await floorOf(h), "the floor caught up before the recovery answered").toBe(Number((await row()).generation));
    // The record the change superseded, put back in place of the committed one, is below the floor: it does not open, and its password signs nobody in.
    await pool.query("update account_records set generation = $2, person_key_version = $3, sealed = $4 where person_handle = $1", [h, superseded.generation, superseded.person_key_version, superseded.sealed]);
    expect((await w.store.openRecord(h)).kind).toBe("unreadable");
    const b = w.browser();
    const res = await b.signin(name, PASSWORD);
    expect([200, 303]).not.toContain(res.statusCode);
    expect(b.session()).toBeUndefined();
  });
});
