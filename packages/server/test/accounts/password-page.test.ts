// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The holder changes their own password (BP-33 Task 10): REQ-SEC-081 items 1 to 7, REQ-SEC-080 items 1 and 3 to 5, REQ-SEC-062 item 1, REQ-SEC-063, REQ-SEC-064,
// REQ-SEC-048, REQ-SEC-016, REQ-SEC-028, REQ-AUD-070. TC-AUTH-048 (a) to (e), (g) to (i), (k) to (m), TC-CRYPT-033 (j).
// Not covered here, and why: the Entra provider (no such provider is built in this version, so there is no route to leave out) and the device token of
// REQ-SEC-062 item 1 (no device token exists; the exemption clause is a known skip).
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PersonRecord } from "../../src/accounts/record.js";
import { FRESH_WINDOW_MS } from "../../src/auth/sessions.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { PASSWORD_REQUESTS } from "../../src/web/enrol.js";
import { HUMAN_PAGES } from "../../src/web/pages.js";
import { BASE_THROTTLE, NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld, type Browser } from "../helpers/factors.js";
import { setTestPassword } from "../helpers/accounts.js";
import { ensureOrgScope, setOrgScopeName } from "../../src/items/store.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const PAGE = "/account/password";
const NEW = "a brand new long passphrase";
const ANOTHER = "yet another long passphrase";

describe("changing your own password (REQ-SEC-081)", () => {
  let w: FactorWorld;
  const pool = () => w.k.db.pool;
  const rec = async (h: PersonHandle): Promise<PersonRecord> => {
    const r = await w.store.openRecord(h);
    if (r.kind !== "ok") throw new Error(r.kind);
    return r.record;
  };
  const changeRecords = async (): Promise<number> => (await pool().query("select count(*)::int as n from audit_records where action = 'account.password_change'")).rows[0].n as number;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  /** An account with a TOTP factor bound from test code (no hold) and a long password. */
  async function account(over: { password?: string } = {}) {
    const name = uniq("pp");
    const h = await w.mkUser(name);
    const password = over.password ?? PASSWORD;
    if (over.password) await setTestPassword(w.store, h, password);
    const secret = await w.bindTotp(h);
    return { name, h, secret, password };
  }
  type Acc = Awaited<ReturnType<typeof account>>;
  /** A browser whose sign-in verified the factor, so its session is fresh and its bit is set. */
  async function signedIn(a: Acc, address?: string): Promise<Browser> {
    w.clock.advance(30);
    const b = w.browser(address);
    expect((await b.signin(a.name, a.password, { code: w.code(a.secret) })).statusCode).toBe(303);
    const first = await b.req("GET", PAGE);
    expect(first.statusCode).toBe(200);
    // One anti-forgery token per reply, on the first visit after sign-in (which clears the cookie): the band's Sign out and the page's own form (or the
    // blocked state's Sign out) carry the value the response set, so a form on this page is never refused for a token the band replaced.
    const tokens = [...first.body.matchAll(/name="csrf" value="([^"]+)"/g)].map((m) => m[1]);
    expect(tokens.length).toBeGreaterThanOrEqual(1);
    expect(new Set(tokens).size).toBe(1);
    expect(tokens[0]).toBe(b.jar.get("__Host-witan_csrf"));
    await b.req("GET", "/account/factors"); // a page with a form, for the anti-forgery token when the password page shows a state instead of its form
    return b;
  }
  const change = (b: Browser, current: string, next: string, extra: Record<string, string> = {}) => b.req("POST", PAGE, { current_password: current, new_password: next, new_password_again: next, ...extra });

  it("the change seals the new hash, flag and epoch, ends every other session, writes one record without a secret, tells the holder, and keeps this session (TC-AUTH-048 a)", async () => {
    const a = await account();
    const b = await signedIn(a, "10.5.0.1");
    const other = await signedIn(a, "10.5.0.2");
    const before = await rec(a.h);
    const records = await changeRecords();
    const res = await change(b, a.password, NEW);
    expect(res.statusCode).toBe(303);
    expect(res.headers["location"]).toBe(`${PAGE}?done=password_changed`);
    const after = await rec(a.h);
    expect(after.passwordHash).toBe(`h:${NEW}`);
    expect(after.passwordLong).toBe(true);
    expect(after.passwordEpoch).toBe((before.passwordEpoch as number) + 1);
    expect(await changeRecords()).toBe(records + 1);
    const row = (await pool().query("select attrs::text as attrs, refs::text as refs from audit_records where action = 'account.password_change' order by 1 desc limit 1")).rows[0];
    for (const secret of [NEW, a.password, a.name]) expect(JSON.stringify(row)).not.toContain(secret);
    expect(row.attrs).toContain("holder");
    expect((await pool().query("select kind, person_handle from notices where subject_handle = $1 and kind = 'password_changed'", [a.h])).rows).toEqual([{ kind: "password_changed", person_handle: a.h }]);
    // This session stays; the other one is gone; the old password no longer signs in, the new one does.
    expect((await b.req("GET", PAGE)).statusCode).toBe(200);
    expect((await other.req("GET", PAGE)).statusCode).toBe(302);
    w.clock.advance(30);
    expect((await w.browser("10.5.0.3").signin(a.name, a.password, { code: w.code(a.secret) })).statusCode).toBe(401);
    w.clock.advance(30);
    expect((await w.browser("10.5.0.4").signin(a.name, NEW, { code: w.code(a.secret) })).statusCode).toBe(303);
  });

  it("a session outside the freshness window is sent to step-up and nothing changes, counts or is recorded (b)", async () => {
    const a = await account();
    const b = await signedIn(a);
    w.clock.advance(FRESH_WINDOW_MS / 1000 + 1);
    const records = await changeRecords();
    const realBefore = w.realVerified.length;
    const res = await change(b, a.password, NEW);
    expect(res.statusCode).toBe(303);
    expect(res.headers["location"]).toContain("/stepup");
    expect((await rec(a.h)).passwordHash).toBe(`h:${a.password}`);
    expect(await changeRecords()).toBe(records);
    expect(w.realVerified.length).toBe(realBefore);
    expect(Number((await w.guardRow(a.h))?.["pw_failures"] ?? 0)).toBe(0);
  });

  describe("the current password counts as a sign-in's does (c)", () => {
    it("a wrong current password counts, the next request waits without checking and without counting, and the cap disables password sign-in", async () => {
      await w.boot({ throttle: { ...BASE_THROTTLE, waitsSeconds: [30, 60], maxFailures: 3 } });
      try {
        const a = await account();
        const b = await signedIn(a);
        const failedAt = async () => Number((await w.guardRow(a.h))?.["pw_failures"] ?? 0);
        const realBefore = w.realVerified.length;
        expect((await change(b, "not the password", NEW)).statusCode).toBe(401);
        expect(await failedAt()).toBe(1);
        expect(w.realVerified.length).toBe(realBefore + 1);
        // During the wait: refused without checking (the right password is not even looked at) and not counted.
        expect((await change(b, a.password, NEW)).statusCode).toBe(401);
        expect(w.realVerified.length).toBe(realBefore + 1);
        expect(await failedAt()).toBe(1);
        expect((await rec(a.h)).passwordHash).toBe(`h:${a.password}`);
        // Two more wrong ones reach the cap of 3: the third disables password sign-in.
        w.clock.advance(31);
        expect((await change(b, "nope one", NEW)).statusCode).toBe(401);
        w.clock.advance(61);
        expect((await change(b, "nope two", NEW)).statusCode).toBe(401);
        expect(Boolean((await w.guardRow(a.h))?.["pw_disabled"])).toBe(true);
        // Disabled: refused without checking, and the page says who turns it back on.
        const realNow = w.realVerified.length;
        const res = await change(b, a.password, NEW);
        expect(res.statusCode).toBe(400);
        expect(res.body).toContain("Ask an administrator to turn it back on. Nothing was changed.");
        expect(res.body).not.toContain("witan reenable");
        expect(res.body).not.toContain("`");
        expect(res.body).not.toContain("An admin");
        expect(w.realVerified.length).toBe(realNow);
        expect((await rec(a.h)).passwordHash).toBe(`h:${a.password}`);
      } finally {
        await w.boot({ throttle: NO_WAIT });
      }
    });

    it("a correct current password resets the count and does not end the longest-wait mode of a re-enable", async () => {
      const a = await account();
      const b = await signedIn(a);
      await pool().query("update account_guard set pw_longest_wait = true, pw_failures = 2 where subject = $1", [a.h]);
      expect((await change(b, a.password, NEW)).statusCode).toBe(303);
      const row = await w.guardRow(a.h);
      expect(Number(row?.["pw_failures"])).toBe(0);
      expect(row?.["pw_longest_wait"]).toBe(true);
    });
  });

  describe("the page says what is wrong when it opens (final review items 13 to 19)", () => {
    it("an account with no second factor sees Add a second factor first and no form", async () => {
      const name = uniq("nf");
      const h = await w.mkUser(name);
      const s = await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now() });
      const b = w.browser();
      b.jar.set("__Host-witan_session", s.cookie);
      const res = await b.req("GET", PAGE);
      expect(res.statusCode).toBe(200);
      expect(res.body).toContain("Add a second factor first");
      expect(res.body).toContain('href="/account/factors"');
      // No form of its own: the one form is the Sign out of the band, which this page wears (Your account current).
      expect(res.body.match(/<form/g)).toHaveLength(1);
      expect(res.body).toContain('action="/signout"');
      expect(res.body).toContain('<a href="/account/factors" aria-current="page">Your account</a>');
    });

    it("a session whose factor was held shows an amber warning with the end time first, the way on, and no form", async () => {
      const a = await account();
      const hold = new Date(w.clock.now().getTime() + 3600_000);
      await w.store.changeRecord(a.h, (r) => void (r.totp = { ...(r.totp as NonNullable<PersonRecord["totp"]>), passwordHoldEndsAt: hold.toISOString() }));
      const b = await signedIn(a);
      const res = await b.req("GET", PAGE);
      expect(res.statusCode).toBe(200);
      expect(res.body).toMatch(/class="warning"[^>]*><strong>You can change your password after <time/);
      expect(res.body).toContain("/stepup?return_to=");
      expect(res.body).not.toContain('name="current_password"');
      expect(res.body).not.toMatch(/REQ-|item \d/);
      const text = res.body.replace(/<[^>]*>/g, "");
      expect(text).toContain("A second factor was added, recovered or reset in the last 24 hours, so for your safety the password stays the same for a day. After that time, confirm it is you and come back.");
      expect(text).not.toContain("free of that wait");
      expect(text).not.toContain("before the recovery");
    });

    it("after the hold ended in a session that confirmed during it, the page says the wait is over and to confirm once more, with no stale hold text", async () => {
      const a = await account();
      const hold = new Date(w.clock.now().getTime() + 3600_000);
      await w.store.changeRecord(a.h, (r) => void (r.totp = { ...(r.totp as NonNullable<PersonRecord["totp"]>), passwordHoldEndsAt: hold.toISOString() }));
      const b = await signedIn(a);
      w.clock.advance(2 * 3600);
      const res = await b.req("GET", PAGE);
      expect(res.statusCode).toBe(200);
      const text = res.body.replace(/<[^>]*>/g, "");
      expect(text).toContain("The 24-hour wait is over, but this session confirmed it was you while the wait was still running. Confirm it is you once more, then change your password.");
      expect(res.body).toContain("/stepup?return_to=");
      for (const stale of ["added or recovered in the last 24 hours", "before the recovery", "free of that wait", "cannot change your password in this session yet"]) expect(text).not.toContain(stale);
      expect(res.body).not.toContain('name="current_password"');
    });

    it("a session that signed in with the password alone is told to sign in again, with a sign-out button and no form", async () => {
      const a = await account();
      const s = await w.sessions.createPageSession(a.h, { secondFactorAt: w.clock.now() });
      const b = w.browser();
      b.jar.set("__Host-witan_session", s.cookie);
      const res = await b.req("GET", PAGE);
      expect(res.body).toContain('class="warning"');
      expect(res.body).toContain("Sign in again with your second factor");
      // The warning asks for a sign-out, so the button sits right under it; the band has its own. Both carry the one token of this reply.
      expect(res.body.match(/action="\/signout"/g)).toHaveLength(2);
      expect(new Set([...res.body.matchAll(/name="csrf" value="([^"]+)"/g)].map((m) => m[1])).size).toBe(1);
      expect(res.body.indexOf("Sign in again with your second factor")).toBeLessThan(res.body.lastIndexOf('action="/signout"'));
      expect(res.body).toContain('<header class="top">');
      expect(res.body).not.toContain('name="current_password"');
    });

    it("the form states the length rules, that connected AI apps are disconnected, that wrong passwords count, and asks for the new password twice", async () => {
      const a = await account();
      const b = await signedIn(a);
      const res = await b.req("GET", PAGE);
      expect(res.body).toContain("at least 8 characters, and at least 15 if you want to be able to remove your last second factor");
      expect(res.body).toContain("disconnected");
      expect(res.body).toContain("Wrong current passwords count");
      expect(res.body).toContain("until an administrator turns it back on.");
      expect(res.body).toContain('name="new_password_again"');
      // The account pages wear the band, Your account current; a refusal of the same form (here the 400 for new entries that differ) is bare.
      expect(res.body).toContain('<a href="/account/factors" aria-current="page">Your account</a>');
      const mismatch = await b.req("POST", PAGE, { current_password: a.password, new_password: NEW, new_password_again: `${NEW} x` });
      expect(mismatch.statusCode).toBe(400);
      expect(mismatch.body).not.toContain('<header class="top">');
      expect(mismatch.body).not.toContain('class="skip"');
    });

    it("during a wait the page says to wait, not that the password is wrong, and is the same for a right and a wrong password (Quinn N1)", async () => {
      await w.boot({ throttle: { ...BASE_THROTTLE, waitsSeconds: [30, 60], maxFailures: 5 } });
      try {
        const a = await account();
        const b = await signedIn(a);
        expect((await change(b, "wrong one", NEW)).statusCode).toBe(401);
        const right = await change(b, a.password, NEW);
        const wrong = await change(b, "another wrong one", NEW);
        for (const res of [right, wrong]) {
          expect(res.statusCode).toBe(401);
          expect(res.body).toContain("You cannot try again yet");
          expect(res.body).toContain('class="warning"');
          expect(res.body).not.toContain("Check the current password");
        }
        const plain = (body: string): string => body.replace(/name="csrf" value="[^"]*"/g, "");
        expect(plain(right.body), "the same page whether the password was right or wrong").toBe(plain(wrong.body));
      } finally {
        await w.boot({ throttle: NO_WAIT });
      }
    });

    it("after a success only the banner and the way back are shown, and say that AI apps must be connected again", async () => {
      const a = await account();
      const b = await signedIn(a);
      const done = await change(b, a.password, NEW);
      expect(done.statusCode).toBe(303);
      const res = await b.req("GET", String(done.headers["location"]));
      expect(res.body).toContain("Your password was changed");
      expect(res.body).toContain("connect them again");
      expect(res.body.match(/<form/g)).toHaveLength(1);
      expect(res.body).toContain('action="/signout"');
      expect(res.body.match(/name="csrf" value="([^"]+)"/)?.[1]).toBe(b.jar.get("__Host-witan_csrf"));
    });

    it("the step-up page says what it is for, and the line after it follows the page the person came from", async () => {
      const a = await account();
      const b = await signedIn(a);
      const up = await b.req("GET", "/stepup?return_to=%2Faccount%2Fpassword");
      expect(up.body).toContain("before you change your password");
      expect(up.body).not.toContain("before you approve");
      const back = await b.req("GET", "/account/password?stepped=1");
      expect(back.body).toContain("You confirmed it is you. Now change your password.");
    });
  });

  describe("who and how (d, g, h, m)", () => {
    it("a recovery session and a binding session are refused, and the route is among the declared password requests (d)", async () => {
      expect(PASSWORD_REQUESTS).toContainEqual({ method: "POST", path: PAGE, field: "new_password" });
      const a = await account();
      const binding = await w.sessions.createPageSession(a.h, { expiresAt: new Date(w.clock.now().getTime() + 600_000) });
      const bb = w.browser();
      bb.jar.set("__Host-witan_session", binding.cookie);
      expect((await change(bb, a.password, NEW)).statusCode).toBeGreaterThanOrEqual(400);
      const rb = w.browser();
      rb.jar.set("__Host-witan_session", (await w.sessions.createPageSession(a.h, { kind: "recovery", factorKind: "recovery_code" })).cookie);
      expect((await change(rb, a.password, NEW)).statusCode).toBeGreaterThanOrEqual(400);
      expect((await rec(a.h)).passwordHash).toBe(`h:${a.password}`);
    });

    it("a request that carries another account's handle or name changes only the session's account (g)", async () => {
      const carol = await account();
      const erin = await account();
      const b = await signedIn(erin);
      const res = await change(b, erin.password, NEW, { username: carol.name, name: carol.name, person_handle: carol.h, handle: carol.h, account: carol.h, subject: carol.h });
      expect(res.statusCode).toBe(303);
      expect((await rec(erin.h)).passwordHash).toBe(`h:${NEW}`);
      expect((await rec(carol.h)).passwordHash).toBe(`h:${carol.password}`);
    });

    it("no session, a wrong or missing anti-CSRF token, a bearer token and an unknown cookie change nothing (h, m)", async () => {
      const a = await account();
      const b = await signedIn(a);
      const noSession = w.browser();
      await noSession.req("GET", "/signin");
      expect((await change(noSession, a.password, NEW)).statusCode).toBe(403);
      const form = (extra: Record<string, string>) => new URLSearchParams({ ...extra, current_password: a.password, new_password: NEW, new_password_again: NEW }).toString();
      const post = (headers: Record<string, string>, payload: string) => w.app.inject({ method: "POST", url: PAGE, headers: { "content-type": "application/x-www-form-urlencoded", ...headers }, payload });
      expect((await post({ cookie: b.cookieHeader() }, form({}))).statusCode).toBe(403);
      expect((await post({ cookie: b.cookieHeader() }, form({ csrf: "x".repeat(40) }))).statusCode).toBe(403);
      expect((await post({ authorization: "Bearer not-a-token" }, form({}))).statusCode).toBe(403);
      const other = w.browser();
      other.jar.set("__Host-witan_session", "a-cookie-of-another-deployment");
      expect((await change(other, a.password, NEW)).statusCode).toBe(403);
      expect((await b.req("GET", PAGE)).statusCode).toBe(200); // a GET shows the form and changes nothing
      // G1 (Rex round 2): the page takes a form post only. A JSON body, plain or with a member named twice, is refused before it is read: nothing is checked.
      const real = w.realVerified.length;
      const fields = `"current_password":${JSON.stringify(a.password)},"new_password":${JSON.stringify(NEW)},"new_password_again":${JSON.stringify(NEW)}`;
      for (const raw of [(csrf: string) => `{"csrf":${JSON.stringify(csrf)},${fields}}`, (csrf: string) => `{"csrf":${JSON.stringify(csrf)},${fields},"new_password_again":""}`]) {
        expect((await b.send(PAGE, { raw })).statusCode).toBe(415);
      }
      expect(w.realVerified.length).toBe(real);
      expect((await rec(a.h)).passwordHash).toBe(`h:${a.password}`);
    });

    it("both routes are in the table of human pages, so the headers of REQ-SEC-078 and REQ-SEC-028 are checked on them; the page is not framed and not cached", async () => {
      expect(HUMAN_PAGES.get(`GET ${PAGE}`)?.session).toBe("page");
      expect(HUMAN_PAGES.get(`POST ${PAGE}`)?.session).toBe("page");
      const a = await account();
      const b = await signedIn(a);
      const res = await b.req("GET", PAGE);
      expect(res.headers["cache-control"]).toContain("no-store");
      expect(String(res.headers["content-security-policy"])).toContain("frame-ancestors 'none'");
    });
  });

  describe("the holds and the new password (e, i)", () => {
    it("a session whose factor was held at verification is refused before the current password is checked or counted (e)", async () => {
      const a = await account();
      const hold = new Date(w.clock.now().getTime() + 3600_000).toISOString();
      await w.store.changeRecord(a.h, (r) => void (r.totp = { ...(r.totp as NonNullable<PersonRecord["totp"]>), passwordHoldEndsAt: hold }));
      const b = await signedIn(a);
      const realBefore = w.realVerified.length;
      const res = await change(b, a.password, NEW);
      expect(res.statusCode).toBe(400);
      expect(res.body).toContain("last 24 hours");
      expect(w.realVerified.length).toBe(realBefore);
      expect(Number((await w.guardRow(a.h))?.["pw_failures"] ?? 0)).toBe(0);
      expect((await rec(a.h)).passwordHash).toBe(`h:${a.password}`);
    });

    it("a session made with the password alone is refused (item 3)", async () => {
      const a = await account();
      const s = await w.sessions.createPageSession(a.h, { secondFactorAt: w.clock.now() });
      const b = w.browser();
      b.jar.set("__Host-witan_session", s.cookie);
      await b.req("GET", PAGE);
      const refused = await change(b, a.password, NEW);
      expect(refused.statusCode).toBe(400);
      // The refusal is bare, so the page keeps its own Sign out: it is the only way to do what the warning asks.
      expect(refused.body).not.toContain('<header class="top">');
      expect(refused.body.match(/action="\/signout"/g)).toHaveLength(1);
      expect((await rec(a.h)).passwordHash).toBe(`h:${a.password}`);
    });

    it("with a bound factor 8 code points are enough; 7 are not; the account name and a shipped-list entry are refused with the blocklist reason", async () => {
      const a = await account();
      const b = await signedIn(a);
      expect((await change(b, a.password, "1234567")).body).toContain("too short");
      const listed = await change(b, a.password, "1234567890");
      expect(listed.statusCode).toBe(400);
      expect(listed.body).toContain("too common");
      expect((await change(b, a.password, a.name.toUpperCase())).body).toContain("too common");
      expect((await rec(a.h)).passwordHash).toBe(`h:${a.password}`);
      expect((await change(b, a.password, "eight-ch")).statusCode).toBe(303);
      expect((await rec(a.h)).passwordLong).toBe(false);
    });

    it("a refusal for the new password's rules does not check or count the current password", async () => {
      const a = await account();
      const b = await signedIn(a);
      const realBefore = w.realVerified.length;
      expect((await change(b, "not the password", "short")).statusCode).toBe(400);
      expect(w.realVerified.length).toBe(realBefore);
      expect(Number((await w.guardRow(a.h))?.["pw_failures"] ?? 0)).toBe(0);
    });
  });

  describe("the organisation name is a context word of every new password (REQ-SEC-064)", () => {
    const ORG = "Zebrafish Holdings";
    beforeAll(async () => {
      const orgId = w.k.keys.currentOrgId;
      await ensureOrgScope(pool(), orgId);
      await setOrgScopeName(pool(), w.k.keys, orgId, ORG);
    });

    it("the change page refuses the organisation name (in any case) as the new password, and accepts another", async () => {
      const a = await account();
      const b = await signedIn(a);
      const realBefore = w.realVerified.length;
      for (const typed of [ORG, ORG.toUpperCase()]) {
        const res = await change(b, a.password, typed);
        expect(res.statusCode).toBe(400);
        expect(res.body).toContain("too common");
      }
      expect(w.realVerified.length).toBe(realBefore); // refused before the current password is checked
      expect((await rec(a.h)).passwordHash).toBe(`h:${a.password}`);
      expect((await change(b, a.password, NEW)).statusCode).toBe(303);
    });

    it("the removal of the last factor, paired with a new password, refuses the organisation name too", async () => {
      const a = await account({ password: "short pw" });
      const s = await w.sessions.createPageSession(a.h, { secondFactorAt: w.clock.now(), factorKind: "totp", passwordUnheld: true });
      const b = w.browser();
      b.jar.set("__Host-witan_session", s.cookie);
      await b.req("GET", "/account/factors");
      const refused = await b.req("POST", "/account/factors/totp/remove", { current_password: "short pw", new_password: ORG, new_password_again: ORG });
      expect(refused.statusCode).toBe(400);
      expect(refused.body).toContain("too common");
      expect((await rec(a.h)).totp).not.toBeNull();
      expect((await rec(a.h)).passwordHash).toBe("h:short pw");
      expect((await b.req("POST", "/account/factors/totp/remove", { current_password: "short pw", new_password: NEW, new_password_again: NEW })).statusCode).toBe(303);
      expect((await rec(a.h)).passwordHash).toBe(`h:${NEW}`);
    });
  });

  describe("races (i, l)", () => {
    it("a session whose current-password check passed just before the holder's own change commits takes the lock and is refused: the holder's new password stays (Kai I3)", async () => {
      const a = await account();
      const holder = await signedIn(a, "10.6.0.1");
      const thief = await signedIn(a, "10.6.0.2");
      let release!: () => void;
      const gate = new Promise<void>((r) => (release = r));
      let held!: () => void;
      const reached = new Promise<void>((r) => (held = r));
      w.verifyHook.current = async () => {
        w.verifyHook.current = undefined;
        held();
        await gate;
      };
      const pending = change(thief, a.password, ANOTHER);
      await reached;
      expect((await change(holder, a.password, NEW)).statusCode).toBe(303);
      release();
      const res = await pending;
      expect(res.statusCode).toBeGreaterThanOrEqual(400);
      expect((await rec(a.h)).passwordHash).toBe(`h:${NEW}`);
    });

    it("two changes at the same moment: exactly one takes effect, with one audit record (5 runs)", async () => {
      for (let i = 0; i < 5; i++) {
        const a = await account();
        const one = await signedIn(a, `10.7.${i}.1`);
        const two = await signedIn(a, `10.7.${i}.2`);
        const records = await changeRecords();
        const res = await Promise.all([change(one, a.password, NEW), change(two, a.password, ANOTHER)]);
        expect(res.filter((r) => r.statusCode === 303)).toHaveLength(1);
        expect(await changeRecords()).toBe(records + 1);
        expect([`h:${NEW}`, `h:${ANOTHER}`]).toContain((await rec(a.h)).passwordHash);
      }
    });
  });

  it("the record from before the change, put back, fails below its floor and the old password does not sign in (TC-CRYPT-033 j)", async () => {
    const a = await account();
    const old = (await pool().query("select person_key_version, generation, sealed from account_records where person_handle = $1", [a.h])).rows[0];
    const b = await signedIn(a);
    expect((await change(b, a.password, NEW)).statusCode).toBe(303);
    await pool().query("update account_records set person_key_version = $2, generation = $3, sealed = $4 where person_handle = $1", [a.h, old.person_key_version, old.generation, old.sealed]);
    w.clock.advance(30);
    expect((await w.browser("10.8.0.1").signin(a.name, a.password, { code: w.code(a.secret) })).statusCode).toBe(401);
  });
});
