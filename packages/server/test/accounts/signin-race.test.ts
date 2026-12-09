// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash, randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Gate } from "../../src/util/gate.js";
import { BASE_THROTTLE, Browser, NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const NEW = "a brand new long passphrase";
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
// Every request of these cases comes from one source, and the default hash gate lets one source hold two places (running or waiting) and turns the rest away
// (429 for a sign-in, an unchecked refusal for the change, which takes its place in the same gate: REQ-SEC-081 item 3, last sentence). With 20 sign-ins in flight the
// change was turned away whenever two of them still held their places when it arrived, and most of the sign-ins never ran. This gate has room for all of them, so the
// cases race what they mean to race. The gate's own bound is tested in `signin-bounds.test.ts`.
const raceGate = (): Gate => new Gate(8, 64);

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
      hashGate: raceGate(),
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
    const change = holder.req("POST", "/account/password", { current_password: PASSWORD, new_password: NEW, new_password_again: NEW });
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
      const [, changed] = await Promise.all([Promise.all(racers.map(attempt)), (async () => (await sleep(60), holder.req("POST", "/account/password", { current_password: PASSWORD, new_password: NEW, new_password_again: NEW })))()]);
      expect(changed.statusCode, `round ${round}: the change is applied`).toBe(303);
      expect(await passwordChanges(a.h), `round ${round}: one change record`).toBe(1);
      for (const [i, b] of racers.entries()) expect(await works(b), `round ${round}, sign-in ${i}: its session, if any, is refused after the commit`).toBe(false);
      expect(await w.liveSessions(a.h), `round ${round}: only the holder's session is live`).toBe(1);
    }
  });

  // BP-34 (#248): the two-step attempt is created under the person lock, after the epoch check.
  const liveAttempts = async (h: string): Promise<number> =>
    (await w.k.db.pool.query("select count(*)::int as n from signin_attempts where person_handle = $1 and used_at is null", [h])).rows[0].n as number;

  it("a change that commits between the password check and the attempt leaves no live attempt and no second-step page (BP-34)", async () => {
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
    // No code in the form: the sign-in verifies the password, and would then create the attempt.
    const sign = racer.signin(a.name, PASSWORD);
    await reached;
    const changed = await holder.req("POST", "/account/password", { current_password: PASSWORD, new_password: NEW, new_password_again: NEW });
    expect(changed.statusCode, "the change commits while the sign-in waits").toBe(303);
    release();
    const out = await sign;
    expect(out.statusCode, "answered as a wrong password, not as the code page").toBe(401);
    expect(out.body).not.toContain('name="code"');
    expect(racer.jar.has("__Host-witan_attempt"), "no attempt cookie").toBe(false);
    expect(await liveAttempts(a.h)).toBe(0);
    expect(((await w.guardRow(a.h))?.["factor_failures"] as number | undefined) ?? 0, "nothing counted on the holder's factor counter").toBe(0);
  });

  it("an attempt that holds an older epoch than the record counts nothing on the factor counter and is refused (BP-34)", async () => {
    const a = await account();
    const holder = await signedIn(a);
    const before = await w.store.openRecord(a.h);
    if (before.kind !== "ok") throw new Error("record");
    // A live attempt row of the old password, as one inserted just before the change would be.
    const token = "stale-" + randomUUID();
    await w.k.db.pool.query(
      "insert into signin_attempts (token_hash, person_handle, return_to, password_epoch, created_at, expires_at) values ($1, $2, '/', $3, now(), now() + interval '5 minutes')",
      [createHash("sha256").update(token).digest("hex"), a.h, before.record.passwordEpoch],
    );
    expect((await holder.req("POST", "/account/password", { current_password: PASSWORD, new_password: NEW, new_password_again: NEW })).statusCode).toBe(303);
    // The change ends the attempts it can see; put the stale one back, live, to stand for one the change could not see.
    await w.k.db.pool.query("update signin_attempts set used_at = null where person_handle = $1", [a.h]);
    const racer = w.browser();
    racer.jar.set("__Host-witan_attempt", token);
    await racer.req("GET", "/signin");
    for (let i = 0; i < 3; i++) {
      w.clock.advance(60);
      const r = await racer.req("POST", "/signin/code", { code: "000000" });
      expect(r.statusCode).toBe(401);
    }
    w.clock.advance(30);
    const good = await racer.req("POST", "/signin/code", { code: w.code(a.secret) });
    expect(good.statusCode, "even the right code issues nothing on the old epoch").toBe(401);
    expect(((await w.guardRow(a.h))?.["factor_failures"] as number | undefined) ?? 0, "wrong codes on a stale attempt cost the factor nothing").toBe(0);
    expect(await w.liveSessions(a.h)).toBe(1);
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
      const refused = await holder.req("POST", "/account/password", { current_password: PASSWORD, new_password: NEW, new_password_again: NEW });
      release();
      expect((await sign).statusCode).toBe(303);
      expect(refused.statusCode, "the change is refused while the sign-in's attempt stands counted").toBe(401);
      expect(await passwordChanges(a.h)).toBe(0);
      expect(await works(racer), "nothing ended its session: the change did not take effect").toBe(true);
    } finally {
      await w.boot({
        throttle: NO_WAIT,
        hashGate: raceGate(),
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
