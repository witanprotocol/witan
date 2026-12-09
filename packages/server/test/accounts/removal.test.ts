// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The removal of a last factor that sets a new password is a password change and is checked as one (REQ-SEC-076 item 3, REQ-SEC-081 items 3 and 5; BP-33 fix
// round 1, items 11 and 12). Also REQ-SEC-081 item 5 on the change page: a check made before another change committed is void. The removal of a lost factor in
// a recovery session still works (REQ-SEC-077 item 4); that end to end case is test/accounts/recover.test.ts "what a recovery session may do".
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { setPassword } from "../../src/accounts/enrol.js";
import { changePassword, type PasswordDeps } from "../../src/accounts/password.js";
import { removeFactorChecked } from "../../src/accounts/removal.js";
import type { PersonRecord } from "../../src/accounts/record.js";
import type { PageSession } from "../../src/auth/sessions.js";
import { FRESH_WINDOW_MS } from "../../src/auth/sessions.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { setTestPassword } from "../helpers/accounts.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";
import { BASE_THROTTLE, NO_WAIT, PASSWORD, startFactorWorld, type Browser, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const SHORT = "short-pw";
const NEW = "a brand new long passphrase";
const REMOVE = "/account/factors/totp/remove";

describe("a removal that sets a new password is a counted password change", () => {
  let w: FactorWorld;
  const pool = () => w.k.db.pool;
  const rec = async (h: PersonHandle): Promise<PersonRecord> => {
    const r = await w.store.openRecord(h);
    if (r.kind !== "ok") throw new Error(r.kind);
    return r.record;
  };
  const failures = async (h: string): Promise<number> => Number((await w.guardRow(h))?.["pw_failures"] ?? 0);
  const changeRecords = async (): Promise<number> => (await pool().query("select count(*)::int as n from audit_records where action = 'account.password_change'")).rows[0].n as number;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  async function account(password = SHORT) {
    const name = uniq("rm");
    const h = await w.mkUser(name);
    if (password !== PASSWORD) await setTestPassword(w.store, h, password);
    const secret = await w.bindTotp(h);
    return { name, h, secret, password };
  }
  type Acc = Awaited<ReturnType<typeof account>>;
  async function signedIn(a: Acc, address?: string): Promise<Browser> {
    w.clock.advance(30);
    const b = w.browser(address);
    expect((await b.signin(a.name, a.password, { code: w.code(a.secret) })).statusCode).toBe(303);
    expect((await b.req("GET", "/account/factors")).statusCode).toBe(200);
    return b;
  }
  const untouched = async (a: Acc): Promise<void> => {
    const r = await rec(a.h);
    expect(r.totp).not.toBeNull();
    expect(r.passwordHash).toBe(`h:${a.password}`);
  };

  describe("through the page", () => {
    it("a thief with a fresh session and no current password cannot take the last factor and set a password: refused, nothing checked, counted or changed", async () => {
      const a = await account();
      const b = await signedIn(a);
      const real = w.realVerified.length;
      const records = await changeRecords();
      const res = await b.req("POST", REMOVE, { new_password: NEW, new_password_again: NEW });
      expect(res.statusCode).toBe(400);
      expect(res.body).toContain("current password");
      await untouched(a);
      expect(w.realVerified.length).toBe(real);
      expect(await failures(a.h)).toBe(0);
      expect(await changeRecords()).toBe(records);
    });

    it("a current password alone, and an empty current password, are refused before any hash and count nothing", async () => {
      const a = await account();
      const b = await signedIn(a);
      const real = w.realVerified.length;
      for (const body of [{ current_password: a.password }, { current_password: "", new_password: NEW, new_password_again: NEW }, { current_password: a.password, new_password: "", new_password_again: "" }] as Record<string, string>[]) {
        const res = await b.req("POST", REMOVE, body);
        expect(res.statusCode, JSON.stringify(body)).toBe(400);
      }
      await untouched(a);
      expect(w.realVerified.length).toBe(real);
      expect(await failures(a.h)).toBe(0);
    });

    it("a second entry of the new password that does not match is refused before anything is checked or counted (item 12)", async () => {
      const a = await account();
      const b = await signedIn(a);
      const real = w.realVerified.length;
      const res = await b.req("POST", REMOVE, { current_password: a.password, new_password: NEW, new_password_again: `${NEW}x` });
      expect(res.statusCode).toBe(400);
      expect(res.body).toContain("not the same");
      const missing = await b.req("POST", REMOVE, { current_password: a.password, new_password: NEW });
      expect(missing.statusCode).toBe(400);
      await untouched(a);
      expect(w.realVerified.length).toBe(real);
      expect(await failures(a.h)).toBe(0);
    });

    it("a new password that breaks its own rules is refused before the current one is checked or counted", async () => {
      const a = await account();
      const b = await signedIn(a);
      const real = w.realVerified.length;
      const res = await b.req("POST", REMOVE, { current_password: a.password, new_password: "too short", new_password_again: "too short" });
      expect(res.statusCode).toBe(400);
      expect(res.body).toContain("too short");
      await untouched(a);
      expect(w.realVerified.length).toBe(real);
      expect(await failures(a.h)).toBe(0);
    });

    it("a removal refused for the hold says what is true: the time while it runs, the wait is over after it, and no word about a recovery (BP-46)", async () => {
      const a = await account();
      const hold = new Date(w.clock.now().getTime() + 300_000); // ends inside the freshness window, so the ended state is reached without a step-up
      await w.store.changeRecord(a.h, (r) => void (r.totp = { ...(r.totp as NonNullable<PersonRecord["totp"]>), passwordHoldEndsAt: hold.toISOString() }));
      const b = await signedIn(a);
      const ask = () => b.req("POST", REMOVE, { current_password: a.password, new_password: NEW, new_password_again: NEW });
      const running = await ask();
      expect(running.statusCode).toBe(400);
      expect(running.body).toContain("Your password cannot be changed in this session yet. A second factor was added, recovered or reset in the last 24 hours, so for your safety the password stays the same for a day. Nothing was changed. You can change it after ");
      expect(running.body).toContain(". Then confirm it is you and try again.");
      w.clock.advance(300);
      const ended = await ask();
      expect(ended.statusCode).toBe(400);
      expect(ended.body).toContain("Nothing was changed. The 24-hour wait is over. Confirm it is you once more, then try again.");
      for (const res of [running, ended]) for (const stale of ["recovered with a recovery code", "before the recovery", "free of the hold", "`"]) expect(res.body).not.toContain(stale);
      await untouched(a);
    });
    it("a wrong current password counts as a sign-in's does, a request in the wait is refused unchecked, and the cap disables password sign-in", async () => {
      await w.boot({ throttle: { ...BASE_THROTTLE, waitsSeconds: [30, 60], maxFailures: 3 } });
      try {
        const a = await account();
        const b = await signedIn(a);
        const real = w.realVerified.length;
        const wrong = await b.req("POST", REMOVE, { current_password: "not the password", new_password: NEW, new_password_again: NEW });
        expect(wrong.statusCode).toBe(401);
        expect(await failures(a.h)).toBe(1);
        expect(w.realVerified.length).toBe(real + 1);
        // During the wait the right password is not even looked at, and the answer is the same as for a wrong one.
        const waiting = await b.req("POST", REMOVE, { current_password: a.password, new_password: NEW, new_password_again: NEW });
        expect(waiting.statusCode).toBe(401);
        expect(waiting.body).toContain("was not checked");
        expect(w.realVerified.length).toBe(real + 1);
        expect(await failures(a.h)).toBe(1);
        w.clock.advance(31);
        expect((await b.req("POST", REMOVE, { current_password: "nope one", new_password: NEW, new_password_again: NEW })).statusCode).toBe(401);
        w.clock.advance(61);
        expect((await b.req("POST", REMOVE, { current_password: "nope two", new_password: NEW, new_password_again: NEW })).statusCode).toBe(401);
        expect(Boolean((await w.guardRow(a.h))?.["pw_disabled"])).toBe(true);
        const now = w.realVerified.length;
        const disabled = await b.req("POST", REMOVE, { current_password: a.password, new_password: NEW, new_password_again: NEW });
        expect(disabled.statusCode).toBe(400);
        expect(disabled.body).toContain("Ask an administrator to turn it back on. Nothing was changed.");
        expect(disabled.body).not.toContain("witan reenable");
        expect(disabled.body).not.toContain("`");
        expect(w.realVerified.length).toBe(now);
        await untouched(a);
      } finally {
        await w.boot({ throttle: NO_WAIT });
      }
    });

    it("the right current password with a matching long new password removes the factor, sets the password and the epoch, writes one record and resets the count", async () => {
      const a = await account();
      const b = await signedIn(a);
      const before = await rec(a.h);
      await pool().query("update account_guard set pw_failures = 2 where subject = $1", [a.h]);
      const records = await changeRecords();
      const res = await b.req("POST", REMOVE, { current_password: a.password, new_password: NEW, new_password_again: NEW });
      expect(res.statusCode).toBe(303);
      const after = await rec(a.h);
      expect(after.totp).toBeNull();
      expect(after.passwordHash).toBe(`h:${NEW}`);
      expect(after.passwordLong).toBe(true);
      expect(after.passwordEpoch).toBe((before.passwordEpoch as number) + 1);
      expect(await changeRecords()).toBe(records + 1);
      expect(await failures(a.h)).toBe(0);
    });

    // BP-44 (decision 260 (1), Sol round 2 finding 4): a removal that needs no new password takes no password. A password sent with it is refused before any
    // check, hash or count, with the same answer whether the current password is right or wrong; the same removal without one goes through.
    it.each([
      { why: "another factor stays bound", password: SHORT, passkey: true },
      { why: "the password already has 15 code points", password: PASSWORD, passkey: false },
    ])("a removal that needs no new password refuses a password sent with it, right or wrong, and checks, hashes and counts nothing ($why)", async ({ password, passkey }) => {
      const a = await account(password);
      if (passkey) await w.bindPasskey(a.h, new SoftAuthenticator());
      const b = await signedIn(a);
      const real = w.realVerified.length;
      const records = await changeRecords();
      const answers: string[] = [];
      for (const form of [
        { current_password: "not the password", new_password: NEW, new_password_again: NEW } as Record<string, string>,
        { current_password: a.password, new_password: NEW, new_password_again: NEW },
        { current_password: "not the password" },
        { current_password: a.password },
        { new_password: NEW, new_password_again: NEW },
        { new_password_again: NEW },
      ]) {
        const res = await b.req("POST", REMOVE, form);
        expect(res.statusCode, JSON.stringify(form)).toBe(400);
        expect(res.body).toContain("takes no password");
        answers.push(res.body.replace(/name="csrf" value="[^"]+"/g, ""));
      }
      // F1 (decision 263): a password field sent more than once carries a value too.
      for (const body of [
        { pairs: [["current_password", "not the password"], ["current_password", "still not it"]] as [string, string][] },
        { pairs: [["new_password_again", NEW], ["new_password_again", NEW]] as [string, string][] },
      ]) {
        const res = await b.send(REMOVE, body);
        expect(res.statusCode, JSON.stringify(body)).toBe(400);
        expect(res.body).toContain("takes no password");
        answers.push(res.body.replace(/name="csrf" value="[^"]+"/g, ""));
      }
      expect(new Set(answers).size, "one answer, whatever the current password").toBe(1);
      // G1 (Rex round 2): the route takes a form post only. A JSON body is refused before it is read, so a member named twice (the parser keeps the last,
      // here empty) or a value that is not one string never reaches the check, and the same removal as plain JSON does not go through either.
      for (const body of [
        { raw: (csrf: string) => `{"csrf":${JSON.stringify(csrf)},"current_password":"not the password","current_password":""}` },
        { raw: (csrf: string) => `{"csrf":${JSON.stringify(csrf)}}` },
        { json: { current_password: 1 } },
        { json: { new_password: [NEW] } },
        { json: { new_password_again: { a: 1 } } },
      ]) {
        expect((await b.send(REMOVE, body)).statusCode, body.raw?.("") ?? JSON.stringify(body)).toBe(415);
      }
      await untouched(a);
      expect(w.realVerified.length).toBe(real);
      expect(await failures(a.h)).toBe(0);
      expect(await changeRecords()).toBe(records);
      // Empty fields are absent: the same removal with no password goes through and leaves the password as it was.
      expect((await b.req("POST", REMOVE, { current_password: "", new_password: "", new_password_again: "" })).statusCode).toBe(303);
      expect((await rec(a.h)).totp).toBeNull();
      expect((await rec(a.h)).passwordHash).toBe(`h:${a.password}`);
      expect(await changeRecords()).toBe(records);
    });
  });

  describe("the order of the checks and the locked step", () => {
    let hashes = 0;
    let verifies = 0;
    const deps = (over: Partial<PasswordDeps> = {}): PasswordDeps => ({
      enrol: { store: w.store, sessions: w.sessions, audit: w.audit.audit, clock: w.clock },
      pool: pool(),
      guard: w.guard,
      verify: async (h, p) => {
        verifies += 1;
        return h === `h:${p}`;
      },
      hash: async (p) => {
        hashes += 1;
        return `h:${p}`;
      },
      slot: async () => () => undefined, // a free place in the hash gate
      ...over,
    });
    const sessionOf = async (a: Acc, withFactor = true): Promise<PageSession> => {
      const made = await w.sessions.createPageSession(a.h, { secondFactorAt: w.clock.now(), ...(withFactor ? { factorKind: "totp" as const } : {}), passwordUnheld: true });
      return (await w.sessions.getPageSession(made.cookie)) as PageSession;
    };
    const reset = (): void => {
      hashes = 0;
      verifies = 0;
    };

    it("no hash runs before the current password verified: a new password that is too short, a wrong current one and a lone current one hash nothing; a right one hashes once", async () => {
      const a = await account();
      const s = await sessionOf(a);
      reset();
      const short = await removeFactorChecked(deps(), s, { factor: "totp", current: a.password, next: "too short", source: "s1" });
      expect(short).toMatchObject({ kind: "refused", why: "password_short" });
      expect([hashes, verifies]).toEqual([0, 0]);
      const wrong = await removeFactorChecked(deps(), s, { factor: "totp", current: "wrong one", next: NEW, source: "s1" });
      expect(wrong).toMatchObject({ kind: "refused", why: "password_wrong" });
      expect([hashes, verifies]).toEqual([0, 1]);
      const alone = await removeFactorChecked(deps(), s, { factor: "totp", current: a.password, source: "s1" });
      expect(alone).toMatchObject({ kind: "refused", why: "password_needed" });
      expect([hashes, verifies]).toEqual([0, 1]);
      const ok = await removeFactorChecked(deps(), s, { factor: "totp", current: a.password, next: NEW, source: "s1" });
      expect(ok.kind).toBe("ok");
      expect([hashes, verifies]).toEqual([1, 2]);
    });

    it("a password change that committed after the current password was verified makes the removal refuse and change nothing (REQ-SEC-076 item 3)", async () => {
      const a = await account();
      const s = await sessionOf(a);
      reset();
      const records = await changeRecords();
      const out = await removeFactorChecked(
        deps({
          step: async () => {
            await w.store.changeRecord(a.h, (r: PersonRecord) => setPassword(r, "h:another-pw", false));
          },
        }),
        s,
        { factor: "totp", current: a.password, next: NEW, source: "s2" },
      );
      expect(out).toMatchObject({ kind: "refused", why: "password_stale" });
      const r = await rec(a.h);
      expect(r.totp).not.toBeNull();
      expect(r.passwordHash).toBe("h:another-pw");
      expect(await changeRecords()).toBe(records);
    });

    // Kai B1 on the BP-44 spec: the locked step decides again whether the removal needs a new password, and refuses when the answer differs from the request's.
    it.each([
      { what: "a change to a password of 15 code points", race: async (h: PersonHandle) => void (await w.store.changeRecord(h, (r: PersonRecord) => setPassword(r, "h:a second long passphrase", true))) },
      { what: "a passkey bound in another tab", race: async (h: PersonHandle) => w.bindPasskey(h, new SoftAuthenticator()) },
    ])("a removal that needed a new password when it was checked is refused, changing nothing, when $what commits before its locked step", async ({ race }) => {
      const a = await account();
      const s = await sessionOf(a);
      reset();
      const records = await changeRecords();
      const before = await rec(a.h);
      const out = await removeFactorChecked(deps({ step: async () => race(a.h) }), s, { factor: "totp", current: a.password, next: NEW, source: "s4" });
      expect(out).toMatchObject({ kind: "refused", why: "password_unexpected" });
      const r = await rec(a.h);
      expect(r.totp).not.toBeNull();
      expect(r.passwordHash).not.toBe(`h:${NEW}`);
      expect(r.passwordEpoch).toBeGreaterThanOrEqual(before.passwordEpoch as number);
      expect(await changeRecords()).toBe(records);
    });

    it("a new hash of the same password does not void the check (REQ-SEC-062 item 5)", async () => {
      const a = await account();
      const s = await sessionOf(a);
      reset();
      const out = await removeFactorChecked(
        deps({
          step: async () => {
            await w.store.changeRecord(a.h, (r: PersonRecord) => void (r.passwordHash = `h:${a.password}`));
          },
        }),
        s,
        { factor: "totp", current: a.password, next: NEW, source: "s3" },
      );
      expect(out.kind).toBe("ok");
    });

    it("the locked step checks the freshness window and that the session is live again, after the current password was checked", async () => {
      const a = await account();
      const s = await sessionOf(a);
      reset();
      const stale = await removeFactorChecked(deps({ step: () => void w.clock.advance(FRESH_WINDOW_MS / 1000 + 1) }), s, { factor: "totp", current: a.password, next: NEW, source: "s4" });
      expect(stale).toMatchObject({ kind: "refused", why: "not_fresh" });
      await untouched(a);
      const b = await account();
      const s2 = await sessionOf(b);
      const gone = await removeFactorChecked(
        deps({ step: async () => void (await pool().query("update page_sessions set revoked_at = $2 where id = $1", [s2.id, w.clock.now()])) }),
        s2,
        { factor: "totp", current: b.password, next: NEW, source: "s5" },
      );
      expect(gone).toMatchObject({ kind: "refused", why: "session_gone" });
      await untouched(b);
    });

    it("a session whose sign-in used the password alone is refused before the current password is checked or anything is hashed", async () => {
      const a = await account();
      const s = await sessionOf(a, false);
      reset();
      const out = await removeFactorChecked(deps(), s, { factor: "totp", current: a.password, next: NEW, source: "s6" });
      expect(out).toMatchObject({ kind: "refused", why: "password_session" });
      expect([hashes, verifies]).toEqual([0, 0]);
      await untouched(a);
    });
  });

  describe("REQ-SEC-081 item 5 on the change page", () => {
    it("a change whose current password was verified before another change committed is refused; a rehash of the same password is not such a change", async () => {
      const a = await account(PASSWORD);
      const mk = async (): Promise<PageSession> => {
        const made = await w.sessions.createPageSession(a.h, { secondFactorAt: w.clock.now(), factorKind: "totp", passwordUnheld: true });
        return (await w.sessions.getPageSession(made.cookie)) as PageSession;
      };
      const d = (over: Partial<PasswordDeps> = {}): PasswordDeps => ({
        enrol: { store: w.store, sessions: w.sessions, audit: w.audit.audit, clock: w.clock },
        pool: pool(),
        guard: w.guard,
        verify: async (h, p) => h === `h:${p}`,
        hash: async (p) => `h:${p}`,
        slot: async () => () => undefined, // a free place in the hash gate
        ...over,
      });
      const s = await mk();
      const refused = await changePassword(d({ step: async () => void (await w.store.changeRecord(a.h, (r: PersonRecord) => setPassword(r, "h:a second long passphrase", true))) }), s, { current: a.password, next: NEW, source: "c1" });
      expect(refused).toMatchObject({ kind: "refused", why: "password_stale" });
      expect((await rec(a.h)).passwordHash).toBe("h:a second long passphrase");
      const s2 = await mk();
      const current = "a second long passphrase";
      const ok = await changePassword(d({ step: async () => void (await w.store.changeRecord(a.h, (r: PersonRecord) => void (r.passwordHash = `h:${current}`))) }), s2, { current, next: NEW, source: "c2" });
      expect(ok.kind).toBe("ok");
    });

    it("a missing or empty current password, and a second entry that differs, are refused and count nothing", async () => {
      const a = await account(PASSWORD);
      const made = await w.sessions.createPageSession(a.h, { secondFactorAt: w.clock.now(), factorKind: "totp", passwordUnheld: true });
      const b = w.browser();
      b.jar.set("__Host-witan_session", made.cookie);
      await b.req("GET", "/account/password");
      const real = w.realVerified.length;
      for (const body of [{ new_password: NEW, new_password_again: NEW }, { current_password: "", new_password: NEW, new_password_again: NEW }] as Record<string, string>[]) {
        expect((await b.req("POST", "/account/password", body)).statusCode).toBe(400);
      }
      expect((await b.req("POST", "/account/password", { current_password: a.password, new_password: NEW, new_password_again: "different long passphrase" })).statusCode).toBe(400);
      expect(w.realVerified.length).toBe(real);
      expect(await failures(a.h)).toBe(0);
      expect((await rec(a.h)).passwordHash).toBe(`h:${PASSWORD}`);
    });
  });
});
