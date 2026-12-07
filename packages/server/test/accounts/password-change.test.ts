// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { whenText } from "../../src/web/time.js";
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { newRecoverySet } from "../../src/accounts/recovery.js";
import type { PersonRecord } from "../../src/accounts/record.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { PASSWORD_REQUESTS } from "../../src/web/enrol.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";
import { Browser, NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";
import { setTestPassword, hashOf } from "../helpers/accounts.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const HOUR = 3600;
const P0 = "short-pw"; // 8 code points: the account's password before the recovery
const P1 = "a brand new long passphrase"; // at least 15 code points

// No password change in a recovery session, and the rules for a change in a full session (BP-31, REQ-SEC-080 items 1 to 4; TC-AUTH-047 (a), (a2), (b), (c1),
// (c3), (e); owner ruling of 2026-12-05).
describe("REQ-SEC-080: password changes (BP-26, BP-31 task)", () => {
  let w: FactorWorld;
  const pool = () => w.k.db.pool;
  const rec = async (h: PersonHandle): Promise<PersonRecord | null> => {
    const r = await w.store.openRecord(h);
    return r.kind === "ok" ? r.record : null;
  };
  const passwordHash = (h: string): Promise<string> => hashOf(w.store, h);
  const removeRecords = async (h: string): Promise<number> =>
    (await pool().query("select count(*)::int as n from audit_records where action = 'factor.remove' and refs::text like $1", [`%${h}%`])).rows[0].n;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  /** An account with a bound TOTP factor, recovery codes and a password (default: the short one P0). */
  async function account(over: { admin?: boolean; password?: string; passkey?: SoftAuthenticator } = {}) {
    const name = uniq("pc");
    const h = await w.mkUser(name, over.admin ? { admin: true } : {});
    const password = over.password ?? P0;
    await setTestPassword(w.store, h, password);
    const secret = await w.bindTotp(h);
    if (over.passkey) await w.bindPasskey(h, over.passkey);
    const set = newRecoverySet(h);
    const r = await w.store.changeRecord(h, (x) => void (x.recoveryHashes = set.hashes));
    if (r.kind !== "ok") throw new Error("could not seal codes");
    return { name, h, secret, codes: set.codes, password };
  }
  type Account = Awaited<ReturnType<typeof account>>;
  async function recovered(a: Account, code = a.codes[0] as string): Promise<Browser> {
    const b = w.browser();
    expect((await b.signin(a.name, a.password)).statusCode).toBe(200);
    expect((await b.req("POST", "/signin/code", { code })).statusCode).toBe(200);
    expect((await b.req("GET", "/recover")).statusCode).toBe(200);
    return b;
  }
  /** A TOTP sign-in. A code counts once and only for a later step than the last one accepted, so each call moves the clock on by one step first. */
  const signinTotp = async (a: Account, secret: string) => {
    w.clock.advance(30);
    const b = w.browser();
    const res = await b.signin(a.name, a.password, { code: w.code(secret) });
    if (res.statusCode === 303) await b.req("GET", "/account/factors"); // the anti-CSRF pair of a signed-in page
    return { b, res };
  };
  /** A browser that holds a session made by test code, with the anti-CSRF pair of the factors page. */
  async function holding(cookie: string): Promise<Browser> {
    const b = w.browser();
    b.jar.set("__Host-witan_session", cookie);
    expect((await b.req("GET", "/account/factors")).statusCode).toBe(200);
    return b;
  }
  /** Moves the clock to one second after the end of the hold that started at `r` (a session made after `r` is still inside its own 24 hours). */
  const toEndOfHold = (r: Date): void => w.clock.advance(24 * HOUR - Math.floor((w.clock.now().getTime() - r.getTime()) / 1000) + 1);
  async function bindNewTotp(b: Browser, h: PersonHandle): Promise<string> {
    expect((await b.req("POST", "/recover/totp/start", {})).statusCode).toBe(200);
    const pending = (await rec(h))?.pendingTotp?.secret ?? "";
    expect((await b.req("POST", "/recover/totp/confirm", { code: w.code(pending) })).statusCode).toBe(200);
    return pending;
  }

  describe("a recovery session never sets or changes the password (items 1 and 2; TC-AUTH-047 a, a2, b)", () => {
    it("removing the last factor of a short password is refused with and without a new password, and changes nothing (a)", async () => {
      const a = await account();
      const b = await recovered(a);
      const before = await passwordHash(a.h);
      const records = await removeRecords(a.h);
      for (const body of [{}, { new_password: P1 }] as Record<string, string>[]) {
        const res = await b.req("POST", "/recover/totp/remove", body);
        expect(res.statusCode, JSON.stringify(body)).toBe(400);
        expect(res.body).toContain("Nothing was changed");
        expect((await rec(a.h))?.totp).not.toBeNull();
      }
      expect(await passwordHash(a.h)).toBe(before);
      expect(await removeRecords(a.h)).toBe(records);
      // The session ended: P1 is not her password, P0 with a later code of the factor still is.
      expect((await w.browser().signin(a.name, P1, { code: w.code(a.secret, 1) })).statusCode).toBe(401);
      expect((await w.browser().signin(a.name, P0, { code: w.code(a.secret, 1) })).statusCode).toBe(303);
    });

    it("the recovery page offers no password field", async () => {
      const a = await account();
      const b = await recovered(a);
      expect((await b.req("GET", "/recover")).body).not.toContain("new_password");
    });

    it("two removals sent at the same moment: at most one is applied and a factor stays bound, with no password asked or set (a2)", async () => {
      const auth = new SoftAuthenticator();
      const a = await account({ passkey: auth });
      const b = await recovered(a);
      const ref = (await rec(a.h))?.passkeys[0]?.ref as string;
      const before = await passwordHash(a.h);
      const out = await Promise.all([b.req("POST", "/recover/totp/remove", {}), b.req("POST", `/recover/${ref}/remove`, {})]);
      expect(out.map((r) => r.statusCode).sort()).toEqual([303, 400]);
      const r = await rec(a.h);
      expect((r?.totp ? 1 : 0) + (r?.passkeys.length ?? 0)).toBe(1);
      expect(await passwordHash(a.h)).toBe(before);
    });

    it("the same pair sent together, five times over: a short password never loses both factors; a password of at least 15 code points may, as item 2 allows (a2)", async () => {
      for (let i = 0; i < 5; i++) {
        const a = await account({ passkey: new SoftAuthenticator() });
        const b = await recovered(a);
        const ref = (await rec(a.h))?.passkeys[0]?.ref as string;
        const out = await Promise.all([b.req("POST", "/recover/totp/remove", {}), b.req("POST", `/recover/${ref}/remove`, {})]);
        expect(out.map((r) => r.statusCode).sort(), `short password, run ${i}`).toEqual([303, 400]);
        const r = await rec(a.h);
        expect((r?.totp ? 1 : 0) + (r?.passkeys.length ?? 0), `short password, run ${i}`).toBe(1);
      }
      // A password of at least 15 code points: the removal of the last factor needs no new password and stays allowed, so both removals may be applied.
      const long = await account({ password: PASSWORD, passkey: new SoftAuthenticator() });
      const c = await recovered(long);
      const ref = (await rec(long.h))?.passkeys[0]?.ref as string;
      const both = await Promise.all([c.req("POST", "/recover/totp/remove", {}), c.req("POST", `/recover/${ref}/remove`, {})]);
      expect(both.map((r) => r.statusCode)).toEqual([303, 303]);
    });

    it("a removal that leaves another factor bound stays allowed, and so does the last factor of a password of at least 15 code points (item 2)", async () => {
      const auth = new SoftAuthenticator();
      const a = await account({ passkey: auth });
      const b = await recovered(a);
      expect((await b.req("POST", "/recover/totp/remove", {})).statusCode).toBe(303);
      const long = await account({ password: PASSWORD });
      const c = await recovered(long);
      expect((await c.req("POST", "/recover/totp/remove", {})).statusCode).toBe(303);
      expect((await rec(long.h))?.totp ?? null).toBeNull();
    });

    it("a request that carries a new password is refused in a recovery session even where the removal itself would be allowed", async () => {
      const long = await account({ password: PASSWORD });
      const b = await recovered(long);
      const before = await passwordHash(long.h);
      const res = await b.req("POST", "/recover/totp/remove", { new_password: P1 });
      expect(res.statusCode).toBe(400);
      expect((await rec(long.h))?.totp).not.toBeNull();
      expect(await passwordHash(long.h)).toBe(before);
    });

    it("binding a new factor stays allowed, asks for no password and replaces the old one (b)", async () => {
      const a = await account();
      const b = await recovered(a);
      const secret = await bindNewTotp(b, a.h);
      expect((await rec(a.h))?.totp?.secret).toBe(secret);
      expect((await w.browser().signin(a.name, P0, { code: w.code(a.secret) })).statusCode).toBe(401); // the old factor's codes are refused
      expect((await w.browser().signin(a.name, P0, { code: w.code(secret, 1) })).statusCode).toBe(303);
    });

    it("every declared password request refuses a recovery session, with the form field filled, and changes nothing", async () => {
      expect(PASSWORD_REQUESTS.length).toBeGreaterThan(0);
      const a = await account();
      const b = await recovered(a);
      const before = await passwordHash(a.h);
      for (const r of PASSWORD_REQUESTS) {
        const path = r.path.replace(":ref", "totp");
        const res = await b.req(r.method, path, { [r.field]: P1 });
        expect(res.statusCode, `${r.method} ${path}`).toBeGreaterThanOrEqual(400);
      }
      expect(await passwordHash(a.h)).toBe(before);
      expect((await rec(a.h))?.totp).not.toBeNull();
    });
  });

  describe("a full session: the sign-in must have verified a factor (item 3; TC-AUTH-047 c3)", () => {
    it("a session whose sign-in used the password alone cannot pair a removal with a new password; one that verified a factor can", async () => {
      const a = await account();
      const passwordOnly = await w.sessions.createPageSession(a.h, { secondFactorAt: w.clock.now() });
      const bad = await holding(passwordOnly.cookie);
      const res = await bad.req("POST", "/account/factors/totp/remove", { current_password: P0, new_password: P1, new_password_again: P1 });
      expect(res.statusCode).toBe(400);
      expect((await rec(a.h))?.totp).not.toBeNull();
      expect(await passwordHash(a.h)).toBe(`h:${P0}`);
      const good = await w.sessions.createPageSession(a.h, { secondFactorAt: w.clock.now(), factorKind: "totp", passwordUnheld: true });
      const b = await holding(good.cookie);
      expect((await b.req("POST", "/account/factors/totp/remove", { current_password: P0, new_password: P1, new_password_again: P1 })).statusCode).toBe(303);
      expect(await passwordHash(a.h)).toBe(`h:${P1}`);
    });
  });

  describe("the hold on password changes (item 4; TC-AUTH-047 c1, e)", () => {
    it("a member whose factor was bound in a recovery cannot change the password until the hold ends, and the page says when (c1)", async () => {
      const a = await account();
      const r = w.clock.now();
      const b = await recovered(a);
      const secret = await bindNewTotp(b, a.h);
      // Before r + H: the new factor signs in, and the removal of it with a new password is refused.
      const first = await signinTotp(a, secret);
      expect(first.res.statusCode).toBe(303);
      const held = await first.b.req("POST", "/account/factors/totp/remove", { current_password: P0, new_password: P1, new_password_again: P1 });
      expect(held.statusCode).toBe(400);
      expect(held.body).toContain(whenText(new Date(r.getTime() + 24 * HOUR * 1000)));
      expect((await rec(a.h))?.totp).not.toBeNull();
      expect(await passwordHash(a.h)).toBe(`h:${P0}`);
      expect((await signinTotp(a, secret)).res.statusCode).toBe(303); // P0 and the new factor still sign her in
      // After the end nothing is refused for the hold any more: a new sign-in makes the same removal and it is accepted.
      toEndOfHold(r);
      const later = await signinTotp(a, secret);
      expect(later.res.statusCode).toBe(303);
      expect((await later.b.req("POST", "/account/factors/totp/remove", { current_password: P0, new_password: P1, new_password_again: P1 })).statusCode).toBe(303);
      expect((await w.browser().signin(a.name, P0)).statusCode).toBe(401);
      expect((await w.browser().signin(a.name, P1)).statusCode).toBe(303);
    });

    it("a later step-up with a factor that was not held authorises the change in a session whose sign-in used a held factor (item 4)", async () => {
      const auth = new SoftAuthenticator();
      const a = await account({ passkey: auth });
      const b = await recovered(a);
      expect((await b.req("POST", "/recover/totp/remove", {})).statusCode).toBe(303);
      const secret = await bindNewTotp(b, a.h);
      // The new TOTP factor is held: it signs her in, but the session it starts does not authorise a password change.
      const { b: s, res } = await signinTotp(a, secret);
      expect(res.statusCode).toBe(303);
      expect((await s.req("POST", "/account/factors/totp/remove", {})).statusCode).toBe(303); // not the last factor: no password involved
      const ref = (await rec(a.h))?.passkeys[0]?.ref as string;
      const held = await s.req("POST", `/account/factors/${ref}/remove`, { current_password: P0, new_password: P1, new_password_again: P1 });
      expect(held.statusCode).toBe(400);
      expect(held.body).toContain("cannot be changed in this session");
      expect(await passwordHash(a.h)).toBe(`h:${P0}`);
      // A step-up with the passkey, which was bound before the recovery, is a verification of a factor that is not held.
      await s.req("GET", "/stepup");
      const ch = (await s.json("/webauthn/options", { purpose: "stepup" })).json<{ challenge: string }>();
      expect((await s.json("/webauthn/verify", { purpose: "stepup", response: auth.assert(ch.challenge) })).statusCode).toBe(200);
      await s.req("GET", "/account/factors");
      expect((await s.req("POST", `/account/factors/${ref}/remove`, { current_password: P0, new_password: P1, new_password_again: P1 })).statusCode).toBe(303);
      expect(await passwordHash(a.h)).toBe(`h:${P1}`);
    });

    it("a verification made while the factor was held does not authorise a change after the hold ends; signing in or stepping up again does (item 4, last sentence)", async () => {
      const a = await account();
      const r = w.clock.now();
      const b = await recovered(a);
      const secret = await bindNewTotp(b, a.h);
      // Sign in 60 seconds before the hold ends (the factor is held), then let the hold end while the freshness window of that sign-in is still open.
      w.clock.advance(24 * HOUR - Math.floor((w.clock.now().getTime() - r.getTime()) / 1000) - 90);
      const { b: s, res } = await signinTotp(a, secret);
      expect(res.statusCode).toBe(303);
      w.clock.advance(120);
      expect(w.clock.now().getTime()).toBeGreaterThan(r.getTime() + 24 * HOUR * 1000);
      const stale = await s.req("POST", "/account/factors/totp/remove", { current_password: P0, new_password: P1, new_password_again: P1 });
      expect(stale.statusCode).toBe(400);
      expect(stale.body).toContain("cannot be changed in this session");
      expect(stale.body).not.toContain("The hold ends at"); // it has ended: the page asks for a new verification instead
      expect(await passwordHash(a.h)).toBe(`h:${P0}`);
      // A step-up after the end verifies a factor that is no longer held: the same removal is then accepted.
      await s.req("GET", "/stepup");
      w.clock.advance(30);
      expect((await s.req("POST", "/stepup", { code: w.code(secret) })).statusCode).toBe(303);
      await s.req("GET", "/account/factors");
      expect((await s.req("POST", "/account/factors/totp/remove", { current_password: P0, new_password: P1, new_password_again: P1 })).statusCode).toBe(303);
      expect(await passwordHash(a.h)).toBe(`h:${P1}`);
    });

    it("a factor bound before the recovery authorises the change during the hold (e)", async () => {
      const auth = new SoftAuthenticator();
      const a = await account({ passkey: auth });
      const b = await recovered(a);
      expect((await b.req("POST", "/recover/totp/remove", {})).statusCode).toBe(303);
      await bindNewTotp(b, a.h);
      // The passkey, bound before the recovery, signs her in: its verification is not held.
      const p = w.browser();
      expect((await p.signin(a.name, P0)).statusCode).toBe(200);
      const ch = (await p.json("/webauthn/options", { purpose: "signin" })).json<{ challenge: string }>();
      expect((await p.json("/webauthn/verify", { purpose: "signin", response: auth.assert(ch.challenge) })).statusCode).toBe(200);
      await p.req("GET", "/account/factors"); // the anti-CSRF pair of a signed-in page
      expect((await p.req("POST", "/account/factors/totp/remove", {})).statusCode).toBe(303); // the new TOTP: not the last factor
      const ref = (await rec(a.h))?.passkeys[0]?.ref as string;
      expect((await p.req("POST", `/account/factors/${ref}/remove`, { current_password: P0, new_password: P1, new_password_again: P1 })).statusCode).toBe(303);
      expect(await passwordHash(a.h)).toBe(`h:${P1}`);
    });

    it("with no recovery on record there is no hold: a normal session changes the password", async () => {
      const a = await account();
      const { b, res } = await signinTotp(a, a.secret);
      expect(res.statusCode).toBe(303);
      expect((await b.req("POST", "/account/factors/totp/remove", { current_password: P0, new_password: P1, new_password_again: P1 })).statusCode).toBe(303);
    });
  });
});
