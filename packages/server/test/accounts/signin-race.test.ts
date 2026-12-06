// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { BASE_THROTTLE, Browser, NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const NEW = "a brand new long passphrase";
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

// A sign-in with the password and a code in one request, racing a password change of the same account (TC-AUTH-048 (n) "one form"): a session that a
// sign-in made with the old password never outlives the commit of the change. The sign-in issues its session on the transaction that holds the person row
// `for share`; the change takes it `for update` and ends every other session after it got it, so whichever commits first, no old-password session is left.
describe("a sign-in racing a password change (REQ-SEC-081, TC-AUTH-048 n)", () => {
  let w: FactorWorld;
  const gate: { hold: Promise<void> | undefined; reached: (() => void) | undefined } = { hold: undefined, reached: undefined };
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({
      throttle: NO_WAIT,
      step: async (name) => {
        if (name !== "after_factor_verified" || !gate.hold) return;
        const held = gate.hold;
        gate.hold = undefined;
        gate.reached?.();
        await held;
      },
    });
  });
  afterAll(async () => {
    await w.stop();
  });

  async function account() {
    const name = uniq("race");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    return { name, h, secret };
  }
  type Acc = Awaited<ReturnType<typeof account>>;
  async function signedIn(a: Acc): Promise<Browser> {
    w.clock.advance(30);
    const b = w.browser();
    expect((await b.signin(a.name, PASSWORD, { code: w.code(a.secret) })).statusCode).toBe(303);
    expect((await b.req("GET", "/account/password")).statusCode).toBe(200);
    return b;
  }
  const works = async (b: Browser): Promise<boolean> => (await b.req("GET", "/account/factors")).statusCode === 200;
  const passwordChanges = async (h: string): Promise<number> =>
    (await w.k.db.pool.query("select count(*)::int as n from audit_records where action = 'account.password_change' and refs::text like $1", [`%${h}%`])).rows[0].n as number;
  /** True once some backend waits for a lock (the change, queued behind the sign-in: first on the account's guard row, where it checks the current password on the person's counter). */
  async function changeIsWaiting(): Promise<boolean> {
    for (let i = 0; i < 200; i++) {
      const r = await w.k.db.pool.query("select 1 from pg_stat_activity where wait_event_type = 'Lock' and datname = current_database()");
      if (r.rows.length > 0) return true;
      await sleep(25);
    }
    return false;
  }

  it("the sign-in holds its transaction after the code verified, the change queues behind it, then both commit: the session the sign-in made is refused afterwards", async () => {
    const a = await account();
    const holder = await signedIn(a);
    w.clock.advance(30);
    const racer = w.browser();
    let release: () => void = () => undefined;
    gate.hold = new Promise<void>((r) => (release = r));
    const reached = new Promise<void>((r) => (gate.reached = r));
    const sign = racer.signin(a.name, PASSWORD, { code: w.code(a.secret) });
    await reached;
    const change = holder.req("POST", "/account/password", { current_password: PASSWORD, new_password: NEW });
    const queued = await changeIsWaiting();
    release();
    expect(queued, "the change is queued behind the sign-in's locks").toBe(true);
    const [signed, changed] = await Promise.all([sign, change]);
    expect(changed.statusCode, "the change commits").toBe(303);
    expect(signed.statusCode, "the sign-in was in flight with the old password and was issued before the change took the lock").toBe(303);
    expect(await passwordChanges(a.h)).toBe(1);
    expect(await works(racer), "the session the sign-in made ended with the change").toBe(false);
    expect(await works(holder), "the session that made the change stays").toBe(true);
    expect(await w.liveSessions(a.h)).toBe(1);
    // The old password signs no one in.
    w.clock.advance(30);
    expect((await w.browser().signin(a.name, PASSWORD, { code: w.code(a.secret) })).statusCode).toBe(401);
  });

  it("20 sign-ins with the password and a code in one request, started around the change, leave no session that works after it, 8 times over", async () => {
    for (let round = 0; round < 8; round++) {
      const a = await account();
      const holder = await signedIn(a);
      const t = { mix: [-1, 0, 1] };
      const racers = Array.from({ length: 20 }, () => w.browser());
      w.clock.advance(30);
      const attempt = async (b: Browser, i: number): Promise<number> => {
        await sleep((i * 7) % 40);
        return (await b.signin(a.name, PASSWORD, { code: w.code(a.secret, t.mix[i % 3] as number) })).statusCode;
      };
      const [, changed] = await Promise.all([Promise.all(racers.map(attempt)), (async () => (await sleep(60), holder.req("POST", "/account/password", { current_password: PASSWORD, new_password: NEW })))()]);
      expect(changed.statusCode, `round ${round}: the change is applied`).toBe(303);
      expect(await passwordChanges(a.h), `round ${round}: one change record`).toBe(1);
      for (const [i, b] of racers.entries()) expect(await works(b), `round ${round}, sign-in ${i}: its session, if any, is refused after the commit`).toBe(false);
      expect(await w.liveSessions(a.h), `round ${round}: only the holder's session is live`).toBe(1);
    }
  });

  it("a sign-in still checking its password counts on the account first, so a change started meanwhile is refused unchecked and changes nothing; the sign-in's session is then rightly live", async () => {
    // Why a case that times 20 sign-ins around a change must first make sure the change took effect: with a wait in force on the account's counter, the change's
    // check of the current password is refused without being made (REQ-SEC-062 item 5), the same way a sign-in's is.
    await w.boot({ throttle: BASE_THROTTLE });
    try {
      const a = await account();
      const holder = await signedIn(a);
      w.clock.advance(30);
      const racer = w.browser();
      let release: () => void = () => undefined;
      const reached = new Promise<void>((reachedIt) => {
        w.verifyHook.current = async () => {
          w.verifyHook.current = undefined;
          reachedIt();
          await new Promise<void>((r) => (release = r));
        };
      });
      const sign = racer.signin(a.name, PASSWORD, { code: w.code(a.secret) });
      await reached;
      const refused = await holder.req("POST", "/account/password", { current_password: PASSWORD, new_password: NEW });
      release();
      expect((await sign).statusCode).toBe(303);
      expect(refused.statusCode, "the change is refused while the sign-in's attempt stands counted").toBe(401);
      expect(await passwordChanges(a.h)).toBe(0);
      expect(await works(racer), "nothing ended its session: the change did not take effect").toBe(true);
    } finally {
      await w.boot({
        throttle: NO_WAIT,
        step: async (name) => {
          if (name !== "after_factor_verified" || !gate.hold) return;
          const held = gate.hold;
          gate.hold = undefined;
          gate.reached?.();
          await held;
        },
      });
    }
  });
});
