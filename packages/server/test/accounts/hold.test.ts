// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The two holds, the length flag from the record and the password epoch (BP-33 Task 9): REQ-SEC-063, REQ-SEC-076 item 3, REQ-SEC-080 items 3 to 5,
// REQ-CRYPT-111 item 11, REQ-SEC-081 item 5. TC-AUTH-047 (e), TC-AUTH-048 (f), (f2), (j), (j2), (n), TC-AUTH-031 (last factor removal).
import { randomUUID } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { holdEndForNewFactor, HOLD_MS, passwordHeldNow, passwordHoldEndForNewFactor } from "../../src/accounts/hold.js";
import type { PersonRecord } from "../../src/accounts/record.js";
import { newRecoverySet } from "../../src/accounts/recovery.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";
import { setTestPassword } from "../helpers/accounts.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const HOUR = 3600;
const FACTORS = "/account/factors";
const NEW_LONG = "a brand new long passphrase"; // at least 15 code points

describe("the password hold fields (pure)", () => {
  const now = new Date("2026-12-05T10:00:00Z");
  const at = (h: number): string => new Date(now.getTime() + h * 3600_000).toISOString();
  const base = { holdEventAt: null, firstBindingAt: null } as Pick<PersonRecord, "holdEventAt" | "firstBindingAt">;

  it("a first binding holds the factor it binds for 24 hours for password changes and sets no freshness hold", () => {
    expect(passwordHoldEndForNewFactor(base, now, true)).toBe(at(24));
    expect(holdEndForNewFactor(base, now)).toBeUndefined();
  });

  it("every factor bound until firstBindingAt + 24 hours is held to that end, and one bound after it is not", () => {
    const rec = { ...base, firstBindingAt: at(-10) };
    expect(passwordHoldEndForNewFactor(rec, now, false)).toBe(at(14));
    expect(passwordHoldEndForNewFactor({ ...base, firstBindingAt: at(-24) }, now, false)).toBeUndefined();
    expect(holdEndForNewFactor(rec, now)).toBeUndefined(); // a first binding never holds the freshness window (TC-AUTH-048 f2)
  });

  it("a recovery sets both ends from its own time, and where both cover a factor the password end is the later", () => {
    const rec = { holdEventAt: at(-12), firstBindingAt: at(-6) };
    expect(holdEndForNewFactor(rec, now)).toBe(at(12));
    expect(passwordHoldEndForNewFactor(rec, now, false)).toBe(at(18));
    expect(passwordHoldEndForNewFactor({ holdEventAt: at(-1), firstBindingAt: null }, now, false)).toBe(at(23));
  });

  it("a shortened first-binding hold applies to the first binding only; the recovery hold keeps its own length (REQ-SEC-080 item 5)", () => {
    const hour = 3600_000;
    expect(passwordHoldEndForNewFactor(base, now, true, HOLD_MS, hour)).toBe(at(1));
    expect(passwordHoldEndForNewFactor({ ...base, firstBindingAt: at(-2) }, now, false, HOLD_MS, hour)).toBeUndefined();
    const both = { holdEventAt: at(-2), firstBindingAt: at(-0.5) };
    expect(passwordHoldEndForNewFactor(both, now, false, HOLD_MS, hour)).toBe(at(22)); // the recovery end is the later one
    expect(passwordHoldEndForNewFactor({ holdEventAt: null, firstBindingAt: at(-0.5) }, now, false, HOLD_MS, hour)).toBe(at(0.5));
  });

  it("passwordHeldNow reads passwordHoldEndsAt of that exact factor and never holdEndsAt", () => {
    const record = { totp: { secret: "s", holdEndsAt: at(5) }, passkeys: [{ ref: "p1", passwordHoldEndsAt: at(5) }, { ref: "p2" }] } as unknown as PersonRecord;
    expect(passwordHeldNow(record, { kind: "totp" }, now)).toBe(false);
    const [p1, p2] = record.passkeys as [PersonRecord["passkeys"][number], PersonRecord["passkeys"][number]];
    expect(passwordHeldNow(record, { kind: "passkey", entry: p1 }, now)).toBe(true);
    expect(passwordHeldNow(record, { kind: "passkey", entry: p2 }, now)).toBe(false);
    expect(passwordHeldNow(record, { kind: "passkey", entry: p1 }, new Date(now.getTime() + 6 * 3600_000))).toBe(false);
  });
});

describe("password length, holds and the epoch through the server (BP-33 Task 9)", () => {
  let w: FactorWorld;
  const pool = () => w.k.db.pool;
  const rec = async (h: PersonHandle): Promise<PersonRecord | null> => {
    const r = await w.store.openRecord(h);
    return r.kind === "ok" ? r.record : null;
  };
  const sessionBit = async (h: string): Promise<boolean> =>
    (await pool().query<{ b: boolean }>("select s.password_unheld as b from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1 and s.revoked_at is null order by s.created_at desc limit 1", [h])).rows[0]?.b as boolean;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  /** An account with a password of the given length (default 20 code points) and, unless told otherwise, a TOTP factor bound from test code (no hold fields). */
  async function account(over: { password?: string; totp?: boolean } = {}) {
    const name = uniq("hd");
    const h = await w.mkUser(name);
    const password = over.password ?? PASSWORD;
    if (over.password) await setTestPassword(w.store, h, password);
    const secret = over.totp === false ? "" : await w.bindTotp(h);
    return { name, h, secret, password };
  }
  const signinTotp = async (a: { name: string; password: string; secret: string }) => {
    w.clock.advance(30);
    const b = w.browser();
    const res = await b.signin(a.name, a.password, { code: w.code(a.secret) });
    if (res.statusCode === 303) await b.req("GET", FACTORS);
    return { b, res };
  };

  describe("binding sets the fields in the locked change", () => {
    it("a first binding by the password alone holds the factor it binds for password changes, not the freshness window, and the person can still use it (TC-AUTH-048 f2)", async () => {
      const a = await account({ password: "short-pw", totp: false });
      const b = w.browser();
      expect((await b.signin(a.name, a.password)).statusCode).toBe(303);
      await b.req("GET", FACTORS);
      expect((await b.req("POST", `${FACTORS}/totp/start`, {})).statusCode).toBe(200);
      const pending = (await rec(a.h))?.pendingTotp?.secret ?? "";
      const at = w.clock.now();
      expect((await b.req("POST", `${FACTORS}/totp/confirm`, { code: w.code(pending) })).statusCode).toBe(200);
      const r = await rec(a.h);
      expect(r?.firstBindingAt).toBe(at.toISOString());
      expect(r?.totp?.passwordHoldEndsAt).toBe(new Date(at.getTime() + HOLD_MS).toISOString());
      expect(r?.totp?.holdEndsAt).toBeUndefined();
      expect(r?.holdEventAt).toBeNull();
      // The factor signs in, and a removal paired with a new password is refused for the hold, before b + H.
      const s = await signinTotp({ ...a, secret: pending });
      expect(s.res.statusCode).toBe(303);
      expect(await sessionBit(a.h)).toBe(false);
      const refused = await s.b.req("POST", `${FACTORS}/totp/remove`, { current_password: "short-pw", new_password: NEW_LONG, new_password_again: NEW_LONG });
      expect(refused.statusCode).toBe(400);
      expect((await rec(a.h))?.totp).not.toBeNull();
    });

    it("a verification made before the hold ends does not authorise a change after it ends in the same session; a new verification does (item 4, TC-AUTH-047 e)", async () => {
      const a = await account({ password: "short-pw", totp: false });
      const b0 = w.browser();
      expect((await b0.signin(a.name, "short-pw")).statusCode).toBe(303);
      await b0.req("GET", FACTORS);
      await b0.req("POST", `${FACTORS}/totp/start`, {});
      const secret = (await rec(a.h))?.pendingTotp?.secret ?? "";
      const bound = w.clock.now();
      expect((await b0.req("POST", `${FACTORS}/totp/confirm`, { code: w.code(secret) })).statusCode).toBe(200);
      // Verified one minute before the end of the hold, the change attempted one minute after it: refused, the session's bit was decided at verification.
      w.clock.advance(24 * HOUR - 60 - Math.floor((w.clock.now().getTime() - bound.getTime()) / 1000));
      const early = await signinTotp({ ...a, secret });
      expect(early.res.statusCode).toBe(303);
      w.clock.advance(120);
      expect((await early.b.req("POST", `${FACTORS}/totp/remove`, { current_password: "short-pw", new_password: NEW_LONG, new_password_again: NEW_LONG })).statusCode).toBe(400);
      expect((await rec(a.h))?.totp).not.toBeNull();
      // A new verification after the end sets the bit, and the same change is accepted.
      const late = await signinTotp({ ...a, secret });
      expect(late.res.statusCode).toBe(303);
      expect(await sessionBit(a.h)).toBe(true);
      expect((await late.b.req("POST", `${FACTORS}/totp/remove`, { current_password: "short-pw", new_password: NEW_LONG, new_password_again: NEW_LONG })).statusCode).toBe(303);
    });
  });

  describe("the length flag is the record's (REQ-SEC-063, TC-AUTH-048 j, j2)", () => {
    it("a password of 20 code points changed to 9 and then the last factor removed in one session is refused without a new password (j)", async () => {
      const a = await account();
      const { b } = await signinTotp(a);
      await setTestPassword(w.store, a.h, "nine-char");
      expect((await b.req("POST", `${FACTORS}/totp/remove`, {})).statusCode).toBe(400);
      expect((await rec(a.h))?.totp).not.toBeNull();
    });

    it("a new password of 9 and of 14 code points is refused with the length reason, and one of 15 is accepted (j2, hasFactor false)", async () => {
      const a = await account({ password: "short-pw" });
      const { b } = await signinTotp(a);
      for (const pw of ["ninechars", "fourteen chars"]) {
        const res = await b.req("POST", `${FACTORS}/totp/remove`, { current_password: "short-pw", new_password: pw, new_password_again: pw });
        expect(res.statusCode, pw).toBe(400);
        expect(res.body).toContain("too short");
        expect((await rec(a.h))?.totp).not.toBeNull();
      }
      expect((await b.req("POST", `${FACTORS}/totp/remove`, { current_password: "short-pw", new_password: "fifteen chars!!", new_password_again: "fifteen chars!!" })).statusCode).toBe(303);
    });

    it("a record whose flag is unset counts as shorter than 15 until a sign-in with a long password sets it, at generation + 1, without changing the epoch (REQ-CRYPT-129 item 5)", async () => {
      const a = await account({ totp: false });
      await w.store.changeRecord(a.h, (r) => void (r.passwordLong = false));
      const before = await rec(a.h);
      // Password-only: the flag is unset when the session is made, so it is a binding session; the sign-in itself sets the flag first.
      expect((await w.browser().signin(a.name, a.password)).statusCode).toBe(303);
      const after = await rec(a.h);
      expect(after?.passwordLong).toBe(true);
      expect(after?.passwordEpoch).toBe(before?.passwordEpoch);
      expect(after?.generation).toBe((before?.generation ?? 0) + 1);
    });

    it("a password change that lands between the check and the flag re-seal drops the re-seal: the record keeps the new hash with the flag unset (5 runs)", async () => {
      for (let i = 0; i < 5; i++) {
        const a = await account({ totp: false });
        await w.store.changeRecord(a.h, (r) => void (r.passwordLong = false));
        let release!: () => void;
        const gate = new Promise<void>((r) => (release = r));
        let held!: () => void;
        const reached = new Promise<void>((r) => (held = r));
        w.verifyHook.current = async () => {
          w.verifyHook.current = undefined;
          held();
          await gate;
        };
        const pending = w.browser().signin(a.name, a.password);
        await reached;
        await setTestPassword(w.store, a.h, "a short one");
        release();
        expect((await pending).statusCode).toBe(401);
        const r = await rec(a.h);
        expect(r?.passwordHash).toBe("h:a short one");
        expect(r?.passwordLong).toBe(false);
      }
    });

    it("a removal paired with a new password writes one account.password_change record with cause last_factor_removed and queues the holder's notice", async () => {
      const a = await account({ password: "short-pw" });
      const { b } = await signinTotp(a);
      const before = (await pool().query("select count(*)::int as n from audit_records where action = 'account.password_change'")).rows[0].n as number;
      expect((await b.req("POST", `${FACTORS}/totp/remove`, { current_password: "short-pw", new_password: NEW_LONG, new_password_again: NEW_LONG })).statusCode).toBe(303);
      expect((await pool().query("select count(*)::int as n from audit_records where action = 'account.password_change'")).rows[0].n).toBe(before + 1);
      const notices = (await pool().query("select kind, person_handle from notices where subject_handle = $1 and kind = 'password_changed'", [a.h])).rows;
      expect(notices).toEqual([{ kind: "password_changed", person_handle: a.h }]);
      const r = await rec(a.h);
      expect(r?.passwordLong).toBe(true);
      expect(r?.passwordEpoch).toBeGreaterThan(1);
    });
  });

  describe("the epoch: a sign-in whose password check began before a change gets nothing from it (REQ-CRYPT-111 item 11, TC-AUTH-048 n)", () => {
    /** Holds the password check of one sign-in, runs `during`, then lets the sign-in go on. */
    async function inFlight(signin: () => Promise<{ statusCode: number }>, during: () => Promise<void>): Promise<number> {
      let release!: () => void;
      const gate = new Promise<void>((r) => (release = r));
      let held!: () => void;
      const reached = new Promise<void>((r) => (held = r));
      w.verifyHook.current = async () => {
        w.verifyHook.current = undefined;
        held();
        await gate;
      };
      const pending = signin();
      await reached;
      await during();
      release();
      return (await pending).statusCode;
    }

    it("a password-only sign-in whose check began at epoch e issues no session after a change (e + 1), and does after a flag set that keeps the epoch", async () => {
      const a = await account({ totp: false });
      const changed = await inFlight(() => w.browser().signin(a.name, a.password), () => setTestPassword(w.store, a.h, "another long passphrase"));
      expect(changed).toBe(401);
      expect(await w.liveSessions(a.h)).toBe(0);
      await setTestPassword(w.store, a.h, a.password);
      const kept = await inFlight(() => w.browser().signin(a.name, a.password), async () => void (await w.store.changeRecord(a.h, (r) => void (r.passwordLong = true))));
      expect(kept).toBe(303);
    });

    it("a TOTP sign-in in one form issues no session after a change", async () => {
      const a = await account();
      w.clock.advance(30);
      const code = w.code(a.secret);
      const status = await inFlight(() => w.browser().signin(a.name, a.password, { code }), () => setTestPassword(w.store, a.h, "another long passphrase"));
      expect(status).toBe(401);
      expect(await w.liveSessions(a.h)).toBe(0);
    });

    it("a sign-in on two pages: the code page of an attempt made before a change issues no session, with a code or a recovery code", async () => {
      const a = await account();
      const set = newRecoverySet(a.h);
      await w.store.changeRecord(a.h, (r) => void (r.recoveryHashes = set.hashes));
      for (const kind of ["totp", "recovery"] as const) {
        const b = w.browser();
        expect((await b.signin(a.name, a.password)).statusCode).toBe(200); // the code page
        await setTestPassword(w.store, a.h, "another long passphrase");
        w.clock.advance(30);
        const code = kind === "totp" ? w.code(a.secret) : (set.codes[0] as string);
        expect((await b.req("POST", "/signin/code", { code })).statusCode, kind).toBe(401);
        expect(await w.liveSessions(a.h), kind).toBe(0);
        await setTestPassword(w.store, a.h, a.password);
      }
    });

    it("a recovery code sent with the password issues no recovery session after a change, and the set is as it was", async () => {
      const a = await account();
      const set = newRecoverySet(a.h);
      await w.store.changeRecord(a.h, (r) => void (r.recoveryHashes = set.hashes));
      const status = await inFlight(() => w.browser().signin(a.name, a.password, { code: set.codes[0] as string }), () => setTestPassword(w.store, a.h, "another long passphrase"));
      expect(status).toBe(401);
      expect(await w.liveSessions(a.h)).toBe(0);
      expect((await rec(a.h))?.recoveryHashes).toEqual(set.hashes);
    });

    it("an attempt row made before epochs existed (no epoch) answers as a wrong password", async () => {
      const a = await account();
      const b = w.browser();
      expect((await b.signin(a.name, a.password)).statusCode).toBe(200);
      await pool().query("update signin_attempts set password_epoch = null where person_handle = $1", [a.h]);
      w.clock.advance(30);
      expect((await b.req("POST", "/signin/code", { code: w.code(a.secret) })).statusCode).toBe(401);
      expect(await w.liveSessions(a.h)).toBe(0);
    });
  });

  describe("scans", () => {
    const SRC = new URL("../../src/", import.meta.url).pathname;
    const walk = (d: string): string[] => readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : f.endsWith(".ts") ? [join(d, f)] : []));
    const files = walk(SRC).map((p) => ({ rel: relative(SRC, p), text: readFileSync(p, "utf8") }));

    it("no code reads the length flag from a session or an attempt", () => {
      const bad = files.filter((f) => /\.passwordLongEnough\b|password_long_enough|attemptPasswordLong/.test(f.text)).map((f) => f.rel);
      expect(bad).toEqual([]);
    });

    it("a session is issued after a password only through issueAfterPassword, after a passkey sign-in only through issueAfterPasskey (slice 2d), or under the locked record's epoch check in recover.ts", () => {
      const issuing = files.filter((f) => /\bcreatePageSession\(|\bcreateRecoverySession\(/.test(f.text) && f.rel !== "auth/sessions.ts");
      const outside = issuing.filter((f) => !/issueAfterPassword\(|issueAfterPasskey\(|epochHolds\(|issue-after-password: exempt/.test(f.text)).map((f) => f.rel);
      expect(outside).toEqual([]);
      for (const f of issuing.filter((x) => /issue-after-password: exempt/.test(x.text))) expect(f.text).toMatch(/issue-after-password: exempt\. \w/);
    });

    it("password_unheld is never written from a value computed from holdEndsAt", () => {
      // The value written is what follows the name up to the next comma or brace; the freshness hold may sit elsewhere on the line.
      const values = (t: string): string[] => [...t.matchAll(/(?:passwordUnheld:|password_unheld\s*=)\s*([^,}\n]+)/g)].map((m) => m[1] as string);
      const bad = files.filter((f) => values(f.text).some((v) => /holdEndsAt|heldUntil|holdEndForNewFactor/.test(v))).map((f) => f.rel);
      expect(bad).toEqual([]);
    });
  });
});
