// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { whenText } from "../../src/web/time.js";
import { randomUUID } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { recoverSignin, RECOVERY_SESSION_MS } from "../../src/accounts/recover.js";
import { normaliseRecoveryCode, newRecoverySet } from "../../src/accounts/recovery.js";
import type { PersonRecord } from "../../src/accounts/record.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { HUMAN_PAGES } from "../../src/web/pages.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";
import { BASE_THROTTLE, Browser, NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";
import { setTestPassword } from "../helpers/accounts.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const HOUR = 3600;
const codesOf = (body: string): string[] => [...body.matchAll(/\b[0-9A-HJKMNP-TV-Z]{4}(?:-[0-9A-HJKMNP-TV-Z]{4}){3}\b/g)].map((m) => m[0]);

// Recovery codes at sign-in and the recovery session (BP-26 Task 13): REQ-SEC-077 items 3 to 5, REQ-SEC-075 item 1, REQ-SEC-027 (no window),
// REQ-SEC-016, REQ-CRYPT-111 item 8. TC-AUTH-043 (b) to (f), 041 (a), 039 (d).
describe("recovery codes at sign-in and the recovery session (BP-26 Task 13)", () => {
  let w: FactorWorld;
  const pool = () => w.k.db.pool;
  const rec = async (h: PersonHandle): Promise<PersonRecord | null> => {
    const r = await w.store.openRecord(h);
    return r.kind === "ok" ? r.record : null;
  };

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  /** An account with a bound TOTP factor and a set of recovery codes (made by test code, never through a route). */
  async function account(over: { admin?: boolean; password?: string } = {}) {
    const name = uniq("rc");
    const h = await w.mkUser(name, over.admin ? { admin: true } : {});
    if (over.password) await setTestPassword(w.store, h, over.password);
    const secret = await w.bindTotp(h);
    const set = newRecoverySet(h);
    const r = await w.store.changeRecord(h, (x) => void (x.recoveryHashes = set.hashes));
    if (r.kind !== "ok") throw new Error("could not seal codes");
    return { name, h, secret, codes: set.codes, hashes: set.hashes, password: over.password ?? PASSWORD };
  }
  type Account = Awaited<ReturnType<typeof account>>;
  const atCodePage = async (a: Account): Promise<Browser> => {
    const b = w.browser();
    expect((await b.signin(a.name, a.password)).statusCode).toBe(200);
    return b;
  };
  /** Signs in with a recovery code on the second page and opens the recovery page (for the anti-CSRF pair). */
  async function recovered(a: Account, code = a.codes[0] as string) {
    const b = await atCodePage(a);
    const res = await b.req("POST", "/signin/code", { code });
    expect(res.statusCode).toBe(200);
    expect((await b.req("GET", "/recover")).statusCode).toBe(200);
    return { b, res, newCodes: codesOf(res.body) };
  }
  const recoverySessions = async (h: string): Promise<number> =>
    (await pool().query("select count(*)::int as n from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1 and s.session_kind = 'recovery' and s.revoked_at is null", [h])).rows[0].n;

  describe("the sign-in", () => {
    it("a recovery code and the right password start a recovery session, show the new set once and end the old set (TC-AUTH-043 b)", async () => {
      const a = await account();
      const b = await atCodePage(a);
      const res = await b.req("POST", "/signin/code", { code: a.codes[3] as string });
      expect(res.statusCode).toBe(200);
      expect(res.headers["location"]).toBeUndefined(); // no redirect, no authorization code, no return to where the person was going
      expect(res.headers["cache-control"]).toBe("no-store");
      // The new set is shown once: the mark is no way off this page, and the codes are in the face that tells 0 from O.
      expect(res.body).toContain('<p class="brand"><svg class="mark"');
      expect(res.body).not.toContain('<a class="brand"');
      expect(res.body).toContain('<pre class="codes">');
      // The recovery page is an unfinished step, and can print the codes of a first passkey.
      const recovery = (await b.req("GET", "/recover")).body;
      expect(recovery).toContain('<button type="submit" class="secondary">Finish and sign out</button>');
      expect(recovery).toContain('<p class="brand"><svg class="mark"');
      expect(recovery).not.toContain('<a class="brand"');
      const fresh = codesOf(res.body);
      expect(fresh).toHaveLength(10);
      expect(fresh.filter((c) => a.codes.includes(c))).toEqual([]);
      // The session is a recovery one: the page-session getter never returns it, the recovery getter does, and it ends 10 minutes after it starts.
      const cookie = b.session() as string;
      expect(await w.sessions.getPageSession(cookie)).toBeNull();
      const s = await w.sessions.getRecoverySession(cookie);
      expect(s?.kind).toBe("recovery");
      expect(s?.secondFactorAt).toBeNull();
      const row = (await pool().query("select created_at, expires_at from page_sessions where id = $1", [s?.id])).rows[0];
      expect(row.expires_at.getTime() - row.created_at.getTime()).toBe(RECOVERY_SESSION_MS);
      // The record: only the new set, and the time of the event for the hold.
      const r = await rec(a.h);
      expect(r?.recoveryHashes).toHaveLength(10);
      expect(r?.recoveryHashes.some((x) => a.hashes.includes(x))).toBe(false);
      expect(r?.holdEventAt).toBe(w.clock.now().toISOString());
      // Every old code is dead, the used one and the unused ones.
      for (const old of a.codes.slice(0, 4)) {
        const again = await w.browser().signin(a.name, a.password, { code: old });
        expect(again.statusCode, old).toBe(401);
      }
      // The new set works once.
      expect((await w.browser().signin(a.name, a.password, { code: fresh[0] as string })).statusCode).toBe(200);
      expect((await w.browser().signin(a.name, a.password, { code: fresh[0] as string })).statusCode).toBe(401);
    });

    it("a recovery code on the one-form sign-in works the same way", async () => {
      const a = await account();
      const b = w.browser();
      const res = await b.signin(a.name, a.password, { code: (a.codes[0] as string).toLowerCase().replace(/-/g, " ") });
      expect(res.statusCode).toBe(200);
      expect(codesOf(res.body)).toHaveLength(10);
      expect(await recoverySessions(a.h)).toBe(1);
    });

    it("a wrong password with a right code gives the wrong-password page and counts only the password (TC-AUTH-043 c)", async () => {
      const a = await account();
      const plain = await w.browser().signin(a.name, "not the password");
      const withCode = await w.browser().signin(a.name, "not the password", { code: a.codes[0] as string });
      expect(withCode.statusCode).toBe(plain.statusCode);
      expect(withCode.body.replace(/value="[^"]*"/g, "")).toBe(plain.body.replace(/value="[^"]*"/g, ""));
      expect((await rec(a.h))?.recoveryHashes).toEqual(a.hashes);
      expect((await w.guardRow(a.h))?.["factor_failures"] ?? 0).toBe(0);
      expect(await recoverySessions(a.h)).toBe(0);
    });

    it("a wrong recovery code counts once on the factor counter, and a TOTP-shaped code never takes the recovery path", async () => {
      const a = await account();
      expect((await w.browser().signin(a.name, a.password, { code: "ABCD-EFGH-JKMN-PQRS" })).statusCode).toBe(401);
      expect((await w.guardRow(a.h))?.["factor_failures"]).toBe(1);
      expect((await w.browser().signin(a.name, a.password, { code: "123456" })).statusCode).toBe(401);
      expect((await w.guardRow(a.h))?.["factor_failures"]).toBe(2);
      expect(normaliseRecoveryCode("123456")).toBeNull();
      expect((await rec(a.h))?.recoveryHashes).toEqual(a.hashes);
    });

    it("two sign-ins that present one unused code at once start at most one session (TC-AUTH-043 d)", async () => {
      const a = await account();
      const [b1, b2] = [await atCodePage(a), await atCodePage(a)];
      const code = a.codes[2] as string;
      const out = await Promise.all([b1.req("POST", "/signin/code", { code }), b2.req("POST", "/signin/code", { code })]);
      expect(out.map((r) => r.statusCode).sort()).toEqual([200, 401]);
      expect(await recoverySessions(a.h)).toBe(1);
    });

    it("with the sign-in attempt out of the picture, concurrent recoveries of one code: exactly one succeeds (Cass PI2)", async () => {
      const a = await account();
      const deps = { store: w.store, guard: w.guard, sessions: w.sessions, audit: w.audit.audit, clock: w.clock };
      const out = await Promise.all([1, 2, 3].map(() => recoverSignin(deps, a.h, a.codes[1] as string, { verifiedEpoch: 1 })));
      expect(out.filter((o) => o.kind === "ok")).toHaveLength(1);
      expect(out.filter((o) => o.kind === "wrong")).toHaveLength(2);
      expect(await recoverySessions(a.h)).toBe(1);
    });

    it("a fault between the record change and the audit append leaves nothing: the code is still good and no session, notice or count exists", async () => {
      const a = await account();
      const faulty = {
        store: w.store,
        guard: w.guard,
        sessions: w.sessions,
        clock: w.clock,
        audit: {
          beginFloor: (...x: Parameters<typeof w.audit.audit.beginFloor>) => w.audit.audit.beginFloor(...x),
          afterCommit: (...x: Parameters<typeof w.audit.audit.afterCommit>) => w.audit.audit.afterCommit(...x),
          append: () => Promise.reject(new Error("injected fault at the audit append")),
        },
      };
      await expect(recoverSignin(faulty, a.h, a.codes[0] as string, { verifiedEpoch: 1 })).rejects.toThrow("injected fault");
      expect((await rec(a.h))?.recoveryHashes).toEqual(a.hashes);
      expect((await rec(a.h))?.holdEventAt ?? null).toBeNull();
      expect(await recoverySessions(a.h)).toBe(0);
      expect((await pool().query("select count(*)::int as n from notices where subject_handle = $1", [a.h])).rows[0].n).toBe(0);
      expect((await w.guardRow(a.h))?.["factor_failures"] ?? 0).toBe(0);
      // The same code, with a working audit path, then works.
      const ok = await recoverSignin({ ...faulty, audit: w.audit.audit }, a.h, a.codes[0] as string, { verifiedEpoch: 1 });
      expect(ok.kind).toBe("ok");
    });
  });

  describe("what a recovery announces and records (TC-AUTH-043 e)", () => {
    it("revokes every other session, tells the holder and every admin, records the recovery without any code, and shows nothing later", async () => {
      const boss = await w.mkUser(uniq("boss"), { admin: true });
      const a = await account();
      const other = await w.sessions.createPageSession(a.h, { secondFactorAt: w.clock.now(), factorKind: "totp" });
      const { b, newCodes } = await recovered(a);
      expect(await w.sessions.getPageSession(other.cookie)).toBeNull();
      expect(await recoverySessions(a.h)).toBe(1);
      expect((await pool().query("select count(*)::int as n from notices where subject_handle = $1 and kind = 'recovery_used' and person_handle = $2", [a.h, a.h])).rows[0].n).toBe(1);
      expect((await pool().query("select count(*)::int as n from notices where subject_handle = $1 and kind = 'recovery_used' and person_handle = $2", [a.h, boss])).rows[0].n).toBe(1);
      const rows = (await pool().query("select action, actor, attrs from audit_records where actor = $1 order by seq", [a.h])).rows;
      expect(rows.map((x) => x.action)).toEqual(["account.recovery", "recovery_codes.issue"]);
      expect(rows[1].attrs).toEqual({ cause: "after_recovery" });
      const haystacks = [
        w.logs.join("\n"),
        JSON.stringify((await pool().query("select * from audit_records")).rows),
        JSON.stringify((await pool().query("select * from notices")).rows),
        b.cookieHeader() + b.seenCookies.join(","),
        (await b.req("GET", "/recover")).body,
      ];
      for (const text of haystacks) for (const c of [...a.codes, ...newCodes, ...newCodes.map((x) => x.replace(/-/g, "")), ...a.codes.map((x) => x.replace(/-/g, ""))]) expect(text.includes(c)).toBe(false);
    });

    it("the session ends 10 minutes and 1 second after it starts, whatever the traffic (TC-AUTH-043 f)", async () => {
      const a = await account();
      const { b } = await recovered(a);
      w.clock.advance(5 * 60);
      expect((await b.req("GET", "/recover")).statusCode).toBe(200); // traffic does not extend it
      w.clock.advance(4 * 60 + 59);
      expect((await b.req("GET", "/recover")).statusCode).toBe(200); // 9 minutes 59 seconds
      w.clock.advance(2);
      expect((await b.req("GET", "/recover")).statusCode).toBe(302); // past 10 minutes and 1 second
      expect(await w.sessions.getRecoverySession(b.session() as string)).toBeNull();
    });

    it("recovery does not start the freshness window, and the session reaches no page action (TC-AUTH-041 a)", async () => {
      const a = await account();
      const { b } = await recovered(a);
      const s = await w.sessions.getRecoverySession(b.session() as string);
      expect(s?.secondFactorAt).toBeNull();
      // Pages that ask `getPageSession`: nothing reaches them with a recovery cookie.
      for (const p of HUMAN_PAGES.values()) {
        if (p.session !== "page") continue;
        if (p.method === "GET" && p.path === "/") {
          // The start page shows the sign-in link to anyone who is not signed in with a full session.
          expect((await b.req("GET", "/")).body).toContain('href="/signin"');
          continue;
        }
        const url = p.path.replace(":id", "00000000-0000-4000-8000-000000000000").replace(":ref", "x");
        const res = p.method === "GET" ? await b.req("GET", url) : await b.req("POST", url, {});
        expect([302, 303, 400, 401, 403, 404], `${p.method} ${url} answered ${res.statusCode}`).toContain(res.statusCode);
        if (res.statusCode === 303) expect(res.headers["location"], url).toMatch(/signin/);
      }
      // The passkey ceremonies of sign-in and step-up, and the MCP endpoint.
      for (const purpose of ["signin", "stepup"]) expect((await b.json("/webauthn/options", { purpose })).statusCode, purpose).not.toBe(200);
      const mcp = await w.app.inject({ method: "POST", url: "/mcp", headers: { cookie: b.cookieHeader(), "content-type": "application/json" }, payload: "{}" });
      expect([401, 403, 404]).toContain(mcp.statusCode);
    });

    it("the recovery routes ask the recovery session getter and every other page asks the page session getter (Kai PI7)", () => {
      const dir = new URL("../../src/web/", import.meta.url);
      const src = (f: string): string => readFileSync(new URL(f, dir), "utf8");
      expect(src("recover.ts")).toContain("getRecoverySession");
      expect(src("recover.ts")).not.toContain("getPageSession");
      for (const f of readdirSync(dir).filter((x) => x.endsWith(".ts") && x !== "recover.ts")) {
        // The passkey options and verify routes read both, for the `register` purpose only (a recovery session may bind a passkey).
        if (f === "webauthn-routes.ts" || f === "signin.ts") continue;
        expect(src(f), f).not.toContain("getRecoverySession");
      }
      expect(src("webauthn-routes.ts").match(/getRecoverySession/g)?.length).toBe(1); // the one `registrar` helper
      // Sign-out reads it once, only to end that recovery session and nothing else (BP-35, REQ-SEC-016).
      expect(src("signin.ts").match(/getRecoverySession/g)?.length).toBe(1);
    });
  });

  describe("the factor counter is shared (TC-AUTH-039 d)", () => {
    it("wrong recovery codes put a wait on the factor counter that a right TOTP code and a right recovery code also meet", async () => {
      await w.boot({ throttle: BASE_THROTTLE });
      try {
        const a = await account();
        expect((await w.browser().signin(a.name, a.password, { code: "ABCD-EFGH-JKMN-PQRS" })).statusCode).toBe(401);
        const g1 = await w.guardRow(a.h);
        expect(g1?.["factor_failures"]).toBe(1);
        expect(g1?.["factor_wait_until"]).not.toBeNull();
        // During the wait: a right TOTP code and a right recovery code are refused unchecked and uncounted.
        expect((await w.browser().signin(a.name, a.password, { code: w.code(a.secret) })).statusCode).toBe(401);
        expect((await w.browser().signin(a.name, a.password, { code: a.codes[0] as string })).statusCode).toBe(401);
        expect((await w.guardRow(a.h))?.["factor_failures"]).toBe(1);
        expect((await rec(a.h))?.recoveryHashes).toEqual(a.hashes);
        // After the wait the right code works and the counter is reset.
        w.clock.advance(HOUR + 1);
        expect((await w.browser().signin(a.name, a.password, { code: a.codes[0] as string })).statusCode).toBe(200);
        expect((await w.guardRow(a.h))?.["factor_failures"]).toBe(0);
        // And the other way round: a wrong TOTP code waits a right recovery code.
        const c = await account();
        expect((await w.browser().signin(c.name, c.password, { code: "000000" })).statusCode).toBe(401);
        expect((await w.browser().signin(c.name, c.password, { code: c.codes[0] as string })).statusCode).toBe(401);
        expect((await rec(c.h))?.recoveryHashes).toEqual(c.hashes);
      } finally {
        await w.boot({ throttle: NO_WAIT });
      }
    });
  });

  describe("what a recovery session may do", () => {
    it("binds a new TOTP factor with no freshness window, removes the lost one, issues no second set, and the window stays closed", async () => {
      const a = await account();
      const { b } = await recovered(a);
      w.clock.advance(9 * 60); // far outside any window; a recovery session needs none
      expect((await b.req("POST", "/recover/totp/remove", {})).statusCode).toBe(303);
      expect((await rec(a.h))?.totp ?? null).toBeNull();
      const start = await b.req("POST", "/recover/totp/start", {});
      expect(start.statusCode).toBe(200);
      const before = (await rec(a.h))?.recoveryHashes;
      const pending = (await rec(a.h))?.pendingTotp?.secret ?? "";
      expect(pending).not.toBe("");
      const done = await b.req("POST", "/recover/totp/confirm", { code: w.code(pending) });
      expect(done.statusCode).toBe(200);
      expect(codesOf(done.body)).toHaveLength(0); // the recovery already issued the set
      expect((await rec(a.h))?.recoveryHashes).toEqual(before);
      expect((await rec(a.h))?.totp?.secret).toBe(pending);
      expect((await w.sessions.getRecoverySession(b.session() as string))?.secondFactorAt).toBeNull();
      // A new set is not asked for in a recovery session.
      expect((await b.req("POST", "/account/recovery-codes", {})).statusCode).not.toBe(200);
      // Ending the session ends only it.
      expect((await b.req("POST", "/recover/end", {})).statusCode).toBe(303);
      expect(await recoverySessions(a.h)).toBe(0);
    });

    it("binds a passkey from the recovery session through the register ceremony", async () => {
      const a = await account();
      const { b } = await recovered(a);
      const auth = new SoftAuthenticator();
      const o = (await b.json("/webauthn/options", { purpose: "register" })).json<{ challenge: string }>();
      const res = await b.json("/webauthn/verify", { purpose: "register", response: auth.register(o.challenge), name: "New phone" });
      expect(res.statusCode).toBe(200);
      expect(res.json<{ next: string }>().next).toBe("/recover");
      expect(res.json<{ recoveryCodes?: string[] }>().recoveryCodes).toBeUndefined();
      expect((await rec(a.h))?.passkeys).toHaveLength(1);
    });

    it("removing the only factor of a short password is refused in a recovery session, with or without a new password: a recovery session never changes the password (REQ-SEC-080 items 1 and 2)", async () => {
      const a = await account({ password: "short-pw" });
      const b = w.browser();
      expect((await b.signin(a.name, "short-pw", { code: a.codes[0] as string })).statusCode).toBe(200);
      await b.req("GET", "/recover");
      expect(((await w.store.openRecord(a.h)) as { record: { passwordLong: boolean } }).record.passwordLong).toBe(false);
      for (const body of [{}, { new_password: "fourteen chars" }, { new_password: "a long new passphrase" }] as Record<string, string>[]) {
        expect((await b.req("POST", "/recover/totp/remove", body)).statusCode, JSON.stringify(body)).toBe(400);
        expect((await rec(a.h))?.totp).not.toBeNull();
      }
      // The password is unchanged: the old one still gets to the code page (the factor is still bound), the new one is a wrong password.
      expect((await w.browser().signin(a.name, "a long new passphrase")).statusCode).toBe(401);
      expect((await w.browser().signin(a.name, "short-pw")).statusCode).toBe(200);
    });
  });

  // BP-44 F1 (decision 263): a recovery session sets no password (REQ-SEC-080 item 1), so a password field sent more than once is refused like a non-empty
  // one, and the removal it came with changes nothing; the same removal without one goes through. G1 (Rex round 2): the route takes a form post only, so a
  // JSON body (a member named twice, the last one empty; a value that is not one string; or no password at all) is refused before it is read.
  it("a removal in a recovery session that carries a repeated password field, or comes as JSON, is refused and changes nothing", async () => {
    const a = await account();
    const { b } = await recovered(a);
    for (const body of [
      { pairs: [["new_password_again", "a long new passphrase"], ["new_password_again", "a long new passphrase"]] as [string, string][] },
      { pairs: [["current_password", "x"], ["current_password", "y"]] as [string, string][] },
    ]) {
      const res = await b.send("/recover/totp/remove", body);
      expect(res.statusCode, JSON.stringify(body)).toBe(400);
      expect(res.body).toContain("A recovery page cannot change your password");
      expect((await rec(a.h))?.totp, JSON.stringify(body)).not.toBeNull();
    }
    for (const body of [
      { raw: (csrf: string) => `{"csrf":${JSON.stringify(csrf)},"new_password":"a long new passphrase","new_password":""}` },
      { raw: (csrf: string) => `{"csrf":${JSON.stringify(csrf)}}` },
      { json: { new_password: ["a long new passphrase"] } },
      { json: { current_password: 7 } },
    ]) {
      expect((await b.send("/recover/totp/remove", body)).statusCode, body.raw?.("") ?? JSON.stringify(body)).toBe(415);
      expect((await rec(a.h))?.totp, JSON.stringify(body)).not.toBeNull();
    }
    expect((await b.req("POST", "/recover/totp/remove", {})).statusCode).toBe(303);
    expect((await rec(a.h))?.totp).toBeNull();
  });

  describe("the hold on a factor bound after a recovery (REQ-SEC-077 item 4, option C)", () => {
    /** Recovers, removes the old TOTP and binds a new one in the recovery session; returns its secret. */
    async function rebind(a: Account): Promise<Buffer> {
      const { b } = await recovered(a);
      expect((await b.req("POST", "/recover/totp/remove", {})).statusCode).toBe(303);
      expect((await b.req("POST", "/recover/totp/start", {})).statusCode).toBe(200);
      const pending = (await rec(a.h))?.pendingTotp?.secret ?? "";
      expect((await b.req("POST", "/recover/totp/confirm", { code: w.code(pending) })).statusCode).toBe(200);
      // The confirming code is used up (REQ-SEC-073 item 2): the next sign-in code is the next step.
      w.clock.advance(31);
      return Buffer.from(pending, "base64url");
    }
    const signinWith = async (a: Account, code: string) => {
      const b = await atCodePage(a);
      const res = await b.req("POST", "/signin/code", { code });
      return { b, res, session: await w.sessions.getPageSession(b.session() ?? "") };
    };

    it("an admin's new factor signs in but opens no window, at sign-in or at step-up, until its hold ends; a verification during the hold does not start it later", async () => {
      const a = await account({ admin: true });
      const eventAt = w.clock.now();
      const secret = await rebind(a);
      const r = await rec(a.h);
      expect(r?.holdEventAt).toBe(eventAt.toISOString());
      expect(r?.totp?.holdEndsAt).toBe(new Date(eventAt.getTime() + 24 * HOUR * 1000).toISOString());
      const code = (offset: number) => w.code(secret.toString("base64url"), offset);
      // Sign-in: a held factor still signs in (REQ-SEC-017 item 1) with no window.
      const first = await signinWith(a, code(0));
      expect(first.res.statusCode).toBe(303);
      expect(first.session?.factorKind).toBe("totp");
      expect(first.session?.secondFactorAt).toBeNull();
      // Step-up with the held factor opens nothing and says until when.
      await first.b.req("GET", "/stepup");
      const step = await first.b.req("POST", "/stepup", { code: code(1) });
      expect(step.statusCode).toBe(200);
      expect(step.body).toContain(whenText(new Date(eventAt.getTime() + 24 * HOUR * 1000)));
      expect((await w.sessions.getPageSession(first.b.session() as string))?.secondFactorAt).toBeNull();
      // After the hold the next verification opens the window; the one made during the hold did not.
      w.clock.advance(24 * HOUR + 1);
      const again = await signinWith(a, code(0));
      expect(again.session?.secondFactorAt?.toISOString()).toBe(w.clock.now().toISOString());
    });

    it("a session made during a hold is not given a window when the hold ends", async () => {
      const a = await account({ admin: true });
      const secret = await rebind(a);
      await w.store.changeRecord(a.h, (x) => void (x.totp && (x.totp.holdEndsAt = new Date(w.clock.now().getTime() + 60_000).toISOString())));
      const { session, b } = await signinWith(a, w.code(secret.toString("base64url")));
      expect(session?.secondFactorAt).toBeNull();
      w.clock.advance(61);
      expect((await w.sessions.getPageSession(b.session() as string))?.secondFactorAt).toBeNull();
    });

    it("a member has no hold: the same new factor opens the window; the role is read at verification, so a member made admin later is held", async () => {
      const a = await account();
      const secret = await rebind(a);
      expect((await rec(a.h))?.totp?.holdEndsAt).toBeDefined(); // recorded whatever the role at the binding
      const code = (offset: number) => w.code(secret.toString("base64url"), offset);
      expect((await signinWith(a, code(0))).session?.secondFactorAt).not.toBeNull();
      await pool().query("update users set is_admin = true where person_id = (select id from persons where person_handle = $1)", [a.h]);
      expect((await signinWith(a, code(1))).session?.secondFactorAt).toBeNull();
    });

    it("a factor bound before the event is not held, and a passkey bound after it is", async () => {
      const a = await account({ admin: true });
      const { b } = await recovered(a);
      const auth = new SoftAuthenticator();
      const o = (await b.json("/webauthn/options", { purpose: "register" })).json<{ challenge: string }>();
      expect((await b.json("/webauthn/verify", { purpose: "register", response: auth.register(o.challenge), name: "New" })).statusCode).toBe(200);
      const r = await rec(a.h);
      expect(r?.totp?.holdEndsAt).toBeUndefined();
      expect(r?.passkeys[0]?.holdEndsAt).toBeDefined();
      // The old TOTP (bound before the event) still opens the window.
      expect((await signinWith(a, w.code(a.secret, 1))).session?.secondFactorAt).not.toBeNull();
      // The new passkey signs in, opens no window, and at step-up says until when.
      const p = w.browser();
      expect((await p.signin(a.name, a.password)).statusCode).toBe(200);
      const ch = (await p.json("/webauthn/options", { purpose: "signin" })).json<{ challenge: string }>();
      const ok = await p.json("/webauthn/verify", { purpose: "signin", response: auth.assert(ch.challenge) });
      expect(ok.statusCode).toBe(200);
      expect((await w.sessions.getPageSession(p.session() as string))?.secondFactorAt).toBeNull();
      await p.req("GET", "/stepup"); // the anti-CSRF pair of a signed-in page
      const so = (await p.json("/webauthn/options", { purpose: "stepup" })).json<{ challenge: string }>();
      const up = await p.json("/webauthn/verify", { purpose: "stepup", response: auth.assert(so.challenge) });
      expect(up.statusCode, up.body).toBe(200);
      expect(up.json<{ next: string }>().next).toMatch(/^\/stepup\/held\?until=/);
      expect((await w.sessions.getPageSession(p.session() as string))?.secondFactorAt).toBeNull();
    });
  });
});
