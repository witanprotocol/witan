// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Guard } from "../../src/accounts/guard.js";
import { AuditUnavailable } from "../../src/audit/errors.js";
import { newRecoverySet } from "../../src/accounts/recovery.js";
import { recoverSignin } from "../../src/accounts/recover.js";
import type { PersonRecord } from "../../src/accounts/record.js";
import type { PersonHandle } from "../../src/directory/types.js";
import type { Browser } from "../helpers/factors.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const L = 3; // the factor cap of this test configuration (the release one is at most 100)
const CAPPED = { ...NO_WAIT, factorMaxFailures: L };
const WRONG = "000000";

// The disable of a TOTP factor at the failure cap (BP-26 Task 14): REQ-SEC-075 items 1 to 4, REQ-SEC-016, REQ-SEC-017 item 1.
// TC-AUTH-039 (c) and (h).
describe("a TOTP factor is disabled at the failure cap (BP-26 Task 14)", () => {
  let w: FactorWorld;
  const pool = () => w.k.db.pool;
  const rec = async (h: PersonHandle): Promise<PersonRecord | null> => {
    const r = await w.store.openRecord(h);
    return r.kind === "ok" ? r.record : null;
  };

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: CAPPED });
  });
  afterAll(async () => {
    await w.stop();
  });

  /** An account with a bound TOTP factor and recovery codes, and two live sessions. */
  async function account(over: { admin?: boolean } = {}) {
    const name = uniq("dz");
    const h = await w.mkUser(name, over.admin ? { admin: true } : {});
    const secret = await w.bindTotp(h);
    const set = newRecoverySet(h);
    expect((await w.store.changeRecord(h, (x) => void (x.recoveryHashes = set.hashes))).kind).toBe("ok");
    const sessions = [await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "totp", passwordLongEnough: true }), await w.sessions.createPageSession(h, { passwordLongEnough: true })];
    return { name, h, secret, codes: set.codes, sessions };
  }
  type Account = Awaited<ReturnType<typeof account>>;
  /** One wrong code after the right password, at the sign-in form. */
  const wrongCode = (a: Account, code = WRONG) => w.browser().signin(a.name, PASSWORD, { code });
  const live = async (h: string): Promise<number> =>
    (await pool().query("select count(*)::int as n from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1 and s.revoked_at is null", [h])).rows[0].n;
  const disabled = async (h: string): Promise<boolean> => (await w.guardRow(h))?.["totp_disabled"] === true;
  const disableRecords = async (h: string) => (await pool().query("select action, actor_kind, actor, attrs, refs from audit_records where action = 'factor.disable' and refs::text like $1", [`%${h}%`])).rows;
  const notices = async (h: string) => (await pool().query("select person_handle, kind, actor_role from notices where subject_handle = $1 and kind = 'factor_disabled'", [h])).rows;

  describe("at sign-in", () => {
    it("L wrong codes after the right password disable the factor, record it without a secret, tell the holder and revoke every session (TC-AUTH-039)", async () => {
      const boss = await w.mkUser(uniq("boss"), { admin: true });
      const a = await account();
      for (let i = 1; i < L; i++) {
        expect((await wrongCode(a)).statusCode).toBe(401);
        expect(await disabled(a.h), `after ${i}`).toBe(false);
        expect(await live(a.h)).toBe(2);
      }
      expect((await wrongCode(a)).statusCode).toBe(401); // the same response as any wrong code (REQ-SEC-075 item 4)
      expect(await disabled(a.h)).toBe(true);
      expect(await live(a.h)).toBe(0);
      for (const s of a.sessions) expect(await w.sessions.getPageSession(s.cookie)).toBeNull();
      const recs = await disableRecords(a.h);
      expect(recs).toHaveLength(1);
      expect(recs[0].actor_kind).toBe("system");
      expect(recs[0].attrs).toEqual({ kind: "totp" });
      expect(JSON.stringify(recs)).not.toContain(a.secret);
      // The holder is told at the next sign-in, and only the holder (admins hear of re-enables and resets, not of this).
      expect(await notices(a.h)).toEqual([{ person_handle: a.h, kind: "factor_disabled", actor_role: "system" }]);
      expect((await notices(a.h)).some((n) => n.person_handle === boss)).toBe(false);
    });

    it("a disabled factor stays bound: the right password with no code, or with a right TOTP code, gets no session, no authorization code and no way to bind a first factor (TC-AUTH-039 c)", async () => {
      const a = await account();
      for (let i = 0; i < L; i++) await wrongCode(a);
      expect(await disabled(a.h)).toBe(true);
      const before = (await pool().query("select count(*)::int as n from page_sessions")).rows[0].n;
      // Password only: the code page, not a session.
      const first = await w.browser().signin(a.name, PASSWORD);
      expect(first.statusCode).toBe(200);
      expect(first.headers["set-cookie"]?.toString() ?? "").not.toContain("witan_session");
      expect(first.body).toContain('name="code"');
      expect(first.body).not.toMatch(/new[_ ]password|first factor|\/account\/factors|totp\/start/i);
      // Password and a right code: refused as a wrong code, and the code is not checked at all.
      const right = await w.browser().signin(a.name, PASSWORD, { code: w.code(a.secret, 5) });
      expect(right.statusCode).toBe(401);
      expect((await pool().query("select count(*)::int as n from page_sessions")).rows[0].n).toBe(before);
      expect((await pool().query("select count(*)::int as n from oauth_codes o join persons p on p.id = o.person_id where p.person_handle = $1", [a.h])).rows[0].n).toBe(0);
      expect(await live(a.h)).toBe(0);
      expect((await rec(a.h))?.totp).not.toBeNull(); // still bound
    });

    it("a recovery code still signs in after the disable, and a new TOTP bound in the recovery session verifies again (Cass PI7)", async () => {
      const a = await account();
      for (let i = 0; i < L; i++) await wrongCode(a);
      expect(await disabled(a.h)).toBe(true);
      const b: Browser = w.browser();
      const res = await b.signin(a.name, PASSWORD, { code: a.codes[0] as string });
      expect(res.statusCode).toBe(200);
      await b.req("GET", "/recover");
      expect((await b.req("POST", "/recover/totp/remove", {})).statusCode).toBe(303);
      expect((await b.req("POST", "/recover/totp/start", {})).statusCode).toBe(200);
      const pending = (await rec(a.h))?.pendingTotp?.secret ?? "";
      expect((await b.req("POST", "/recover/totp/confirm", { code: w.code(pending) })).statusCode).toBe(200);
      expect(await disabled(a.h)).toBe(false);
      expect((await w.browser().signin(a.name, PASSWORD, { code: w.code(pending, 1) })).statusCode).toBe(303);
    });

    it("wrong recovery codes share the counter and disable the factor at the cap (REQ-SEC-075 item 1)", async () => {
      const a = await account();
      expect((await wrongCode(a)).statusCode).toBe(401);
      expect((await wrongCode(a, "ABCD-EFGH-JKMN-PQRS")).statusCode).toBe(401);
      expect(await disabled(a.h)).toBe(false);
      expect((await wrongCode(a, "ABCD-EFGH-JKMN-QRST")).statusCode).toBe(401);
      expect(await disabled(a.h)).toBe(true);
      expect(await live(a.h)).toBe(0);
      expect(await disableRecords(a.h)).toHaveLength(1);
      expect(await notices(a.h)).toHaveLength(1);
      // The recovery codes are untouched and still work (subject to waits, none here).
      expect((await rec(a.h))?.recoveryHashes).toHaveLength(10);
      expect((await w.browser().signin(a.name, PASSWORD, { code: a.codes[0] as string })).statusCode).toBe(200);
    });

    it("L wrong passwords with a wrong code never disable the factor, and L minus 1 failures, a success and L minus 1 again do not either (TC-AUTH-039 h; d)", async () => {
      const a = await account();
      for (let i = 0; i < L + 2; i++) expect((await w.browser().signin(a.name, "not the password", { code: WRONG })).statusCode).toBe(401);
      expect(await disabled(a.h)).toBe(false);
      expect((await w.guardRow(a.h))?.["factor_failures"] ?? 0).toBe(0);
      for (let i = 1; i < L; i++) await wrongCode(a);
      expect((await w.browser().signin(a.name, PASSWORD, { code: w.code(a.secret, 1) })).statusCode).toBe(303);
      expect((await w.guardRow(a.h))?.["factor_failures"]).toBe(0);
      for (let i = 1; i < L; i++) await wrongCode(a);
      expect(await disabled(a.h)).toBe(false);
      expect(await disableRecords(a.h)).toHaveLength(0);
    });

    it("an account with no TOTP factor is not disabled by wrong recovery codes: there is nothing to disable, and nothing is recorded", async () => {
      const name = uniq("nt");
      const h = await w.mkUser(name);
      const set = newRecoverySet(h);
      await w.store.changeRecord(h, (x) => void (x.recoveryHashes = set.hashes));
      for (let i = 0; i < L + 1; i++) await w.browser().signin(name, PASSWORD, { code: "ABCD-EFGH-JKMN-PQRS" });
      expect(await disabled(h)).toBe(false);
      expect(await disableRecords(h)).toHaveLength(0);
      expect(await notices(h)).toHaveLength(0);
    });
  });

  describe("at step-up", () => {
    it("wrong codes at step-up count on the same counter, disable the factor at the cap and end the session that asked", async () => {
      const a = await account();
      const b = w.browser();
      expect((await b.signin(a.name, PASSWORD, { code: w.code(a.secret, 1) })).statusCode).toBe(303);
      await b.req("GET", "/stepup");
      for (let i = 1; i < L; i++) expect((await b.req("POST", "/stepup", { code: WRONG })).statusCode).toBe(401);
      expect(await disabled(a.h)).toBe(false);
      expect((await b.req("POST", "/stepup", { code: WRONG })).statusCode).toBe(401);
      expect(await disabled(a.h)).toBe(true);
      expect(await live(a.h)).toBe(0);
      expect(await w.sessions.getPageSession(b.session() as string)).toBeNull();
      expect(await disableRecords(a.h)).toHaveLength(1);
    });
  });

  it("no route of the server turns password sign-in back on: the re-enable is the local command only (REQ-SEC-062 item 4)", () => {
    expect(w.app.printRoutes()).not.toMatch(/re-?enable/i);
  });

  describe("as one step", () => {
    const guardOf = (audit = w.audit.audit) => new Guard({ pool: pool(), clock: w.clock, keys: w.k.keys, throttle: CAPPED, audit });
    const attempt = (g: Guard, h: PersonHandle) => g.attemptTotp(h, WRONG, { accounts: w.store, sessions: w.sessions, onSuccess: async () => true });

    it("attempts sent at once, past the cap, disable once and record once", async () => {
      const a = await account();
      const g = guardOf();
      const out = await Promise.all(Array.from({ length: 12 }, () => attempt(g, a.h)));
      expect(out.filter((o) => o.kind === "wrong").length).toBe(L);
      expect(out.filter((o) => o.kind === "refused").length).toBe(12 - L);
      expect(await disableRecords(a.h)).toHaveLength(1);
      expect(await notices(a.h)).toHaveLength(1);
      expect((await w.guardRow(a.h))?.["factor_failures"]).toBe(L);
    });

    const brokenAppend = () =>
      ({ beginFloor: w.audit.audit.beginFloor, afterCommit: w.audit.audit.afterCommit, newActionId: w.audit.audit.newActionId, append: () => Promise.reject(new Error("injected fault at the audit append")) }) as unknown as typeof w.audit.audit;
    const pendingAt = async (h: string) => (await w.guardRow(h))?.["factor_cap_pending_at"] ?? null;

    // Final review S2 (Rex B2, Sol I2; REQ-AUD-023): the attempt that reaches the cap answers as a failed attempt even when its disable cannot be recorded, and
    // every later attempt on the counter is refused unchecked until a transaction that commits the disable and its record has committed.
    it("an audit log that cannot be appended to: the cap-reaching attempt is a failed attempt, the disable is undone whole and the cap is pending", async () => {
      const a = await account();
      const g0 = guardOf();
      for (let i = 1; i < L; i++) expect((await attempt(g0, a.h)).kind).toBe("wrong");
      expect((await attempt(guardOf(brokenAppend()), a.h)).kind).toBe("wrong"); // not an error, and not `unavailable`: the answer of a wrong code
      expect(await disabled(a.h)).toBe(false);
      expect((await w.guardRow(a.h))?.["factor_failures"]).toBe(L - 1);
      expect(await pendingAt(a.h)).not.toBeNull();
      expect(await live(a.h)).toBe(2);
      expect(await notices(a.h)).toHaveLength(0);
      expect(await disableRecords(a.h)).toHaveLength(0);
    });

    it("while the cap is pending a correct TOTP code is refused unchecked, with the log still down, and no session starts", async () => {
      const a = await account();
      const g0 = guardOf();
      for (let i = 1; i < L; i++) await attempt(g0, a.h);
      const gb = guardOf(brokenAppend());
      expect((await attempt(gb, a.h)).kind).toBe("wrong");
      const good = (g: Guard) => g.attemptTotp(a.h, w.code(a.secret, 0), { accounts: w.store, sessions: w.sessions, onSuccess: async () => true });
      expect((await good(gb)).kind).toBe("refused");
      expect((await w.guardRow(a.h))?.["totp_last_step"] ?? null).toBeNull(); // the code was not checked, so no step was taken
      expect(await disabled(a.h)).toBe(false);
      expect(await pendingAt(a.h)).not.toBeNull();
    });

    it("with the log back, the next attempt of any code runs the disable and its record, refuses that attempt, and a correct code is refused after it", async () => {
      const a = await account();
      const g0 = guardOf();
      for (let i = 1; i < L; i++) await attempt(g0, a.h);
      expect((await attempt(guardOf(brokenAppend()), a.h)).kind).toBe("wrong");
      const good = () => g0.attemptTotp(a.h, w.code(a.secret, 0), { accounts: w.store, sessions: w.sessions, onSuccess: async () => true });
      expect((await good()).kind).toBe("refused"); // the retry: the disable commits, the code is still not checked
      expect(await disabled(a.h)).toBe(true);
      expect(await pendingAt(a.h)).toBeNull();
      expect(await disableRecords(a.h)).toHaveLength(1);
      expect(await notices(a.h)).toHaveLength(1);
      expect(await live(a.h)).toBe(0);
      expect((await good()).kind).toBe("refused"); // a disabled factor accepts no code
    });

    it("a fault at the revocation is the same: a failed attempt, the disable undone whole, the cap pending", async () => {
      const a = await account();
      const g0 = guardOf();
      for (let i = 1; i < L; i++) await attempt(g0, a.h);
      const failing = { ...w.sessions, revokeSessionsFor: () => Promise.reject(new Error("injected fault at the revocation")) } as unknown as typeof w.sessions;
      expect((await g0.attemptTotp(a.h, WRONG, { accounts: w.store, sessions: failing, onSuccess: async () => true })).kind).toBe("wrong");
      expect(await disabled(a.h)).toBe(false);
      expect((await w.guardRow(a.h))?.["factor_failures"]).toBe(L - 1);
      expect(await pendingAt(a.h)).not.toBeNull();
      expect(await live(a.h)).toBe(2);
    });

    it("an audit log that is unavailable before the first wrong code of the account changes nothing and answers `unavailable` (no cap in sight)", async () => {
      const a = await account();
      const down = { beginFloor: () => Promise.reject(new AuditUnavailable("store")), afterCommit: w.audit.audit.afterCommit, newActionId: w.audit.audit.newActionId, append: w.audit.audit.append } as unknown as typeof w.audit.audit;
      // Far from the cap the failure needs no record and no keyring: it is counted as ever.
      expect((await attempt(guardOf(down), a.h)).kind).toBe("wrong");
      expect((await w.guardRow(a.h))?.["factor_failures"]).toBe(1);
      expect(await pendingAt(a.h)).toBeNull();
    });

    describe("a recovery code shares the pending cap", () => {
      const deps = (g: Guard, audit = w.audit.audit) => ({ store: w.store, guard: g, sessions: w.sessions, audit, clock: w.clock });

      it("a wrong recovery code reaches the cap while the record cannot be appended: a wrong code, the cap pending; the next attempt, correct or not, is refused and runs the disable", async () => {
        const a = await account();
        const g0 = guardOf();
        for (let i = 1; i < L; i++) await attempt(g0, a.h);
        const gb = guardOf(brokenAppend());
        expect((await recoverSignin(deps(gb, brokenAppend()), a.h, "ABCD-EFGH-JKMN-PQRS", { passwordLongEnough: true })).kind).toBe("wrong");
        expect(await disabled(a.h)).toBe(false);
        expect((await w.guardRow(a.h))?.["factor_failures"]).toBe(L - 1);
        expect(await pendingAt(a.h)).not.toBeNull();
        expect((await rec(a.h))?.recoveryHashes).toHaveLength(10);
        // The correct code, with the log still down: refused, not checked, the set untouched.
        expect((await recoverSignin(deps(gb, brokenAppend()), a.h, a.codes[0] as string, { passwordLongEnough: true })).kind).toBe("refused");
        expect((await rec(a.h))?.recoveryHashes).toHaveLength(10);
        // With the log back: the correct code is refused once more, and the disable it ran has committed with its record.
        expect((await recoverSignin(deps(g0), a.h, a.codes[0] as string, { passwordLongEnough: true })).kind).toBe("refused");
        expect(await disabled(a.h)).toBe(true);
        expect(await pendingAt(a.h)).toBeNull();
        expect(await disableRecords(a.h)).toHaveLength(1);
        // The recovery code still works after the disable (REQ-SEC-017 item 1).
        expect((await recoverSignin(deps(g0), a.h, a.codes[0] as string, { passwordLongEnough: true })).kind).toBe("ok");
      });
    });

    it("a faulting guard row write in the recovery transaction leaves the old code usable: the longest-wait flag is part of it (final review S6)", async () => {
      const a = await account();
      const g0 = guardOf();
      const deps0 = (g: Guard) => ({ store: w.store, guard: g, sessions: w.sessions, audit: w.audit.audit, clock: w.clock });
      const before = (await rec(a.h))?.recoveryHashes;
      const failing = Object.assign(Object.create(g0) as Guard, { signinCompleted: () => Promise.reject(new Error("injected fault at the guard update")) });
      await expect(recoverSignin(deps0(failing), a.h, a.codes[0] as string, { passwordLongEnough: true })).rejects.toThrow("injected fault");
      expect((await rec(a.h))?.recoveryHashes).toEqual(before);
      expect(await live(a.h)).toBe(2);
      expect((await recoverSignin(deps0(g0), a.h, a.codes[0] as string, { passwordLongEnough: true })).kind).toBe("ok");
    });
  });
});
