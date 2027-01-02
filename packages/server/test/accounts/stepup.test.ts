// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { requireFresh } from "../../src/accounts/fresh.js";
import { isFresh, SESSION_COOKIE } from "../../src/auth/sessions.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type Browser, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

// Step-up and the freshness window (BP-26 Task 6; REQ-SEC-027, REQ-SEC-048, TC-AUTH-041).
describe("step-up and freshness", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  const sessionOf = async (b: Browser) => (await w.sessions.getPageSession(b.session() ?? "")) ?? null;
  const fresh = async (b: Browser) => {
    const s = await sessionOf(b);
    return s ? isFresh(s, w.clock.now()) : false;
  };
  /** A person with a factor, signed in through the code step; the window starts at that sign-in. */
  async function factored(prefix: string) {
    const name = uniq(prefix);
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    const b = w.browser();
    expect((await b.signin(name, PASSWORD, { code: w.code(secret) })).statusCode).toBe(303);
    return { name, h, secret, b };
  }
  const deps = () => ({ accounts: w.store, guard: w.guard, clock: w.clock });

  it("the window is absolute: open at the sign-in, still open at 10 minutes, closed at 10 minutes and 1 second, and activity does not extend it (TC-AUTH-041 b)", async () => {
    const { b } = await factored("window");
    expect(await fresh(b)).toBe(true);
    w.clock.advance(5 * 60);
    await b.req("GET", "/"); // activity
    expect(await fresh(b)).toBe(true);
    w.clock.advance(5 * 60);
    expect(await fresh(b)).toBe(true); // exactly 10 minutes
    w.clock.advance(1);
    expect(await fresh(b)).toBe(false);
  });

  it("step-up with a right code reopens the window on that session only; two sessions are independent (TC-AUTH-041 c)", async () => {
    const { name, secret, b } = await factored("independent");
    const other = w.browser("10.7.7.7");
    w.clock.advance(60);
    await other.signin(name, PASSWORD, { code: w.code(secret) });
    w.clock.advance(11 * 60);
    expect([await fresh(b), await fresh(other)]).toEqual([false, false]);
    const page = await b.req("GET", "/stepup?return_to=%2Fapprovals%2Fp1");
    expect(page.statusCode).toBe(200);
    const res = await b.req("POST", "/stepup", { code: w.code(secret), return_to: "/approvals/p1" });
    expect(res.statusCode).toBe(303);
    expect(res.headers["location"]).toBe("/approvals/p1?stepped=1");
    expect([await fresh(b), await fresh(other)]).toEqual([true, false]);
  });

  // TC-AUTH-057 (d), #277 item 1: the step-up returns only to a page that asks for one; the admin page gets its draft key back (REQ-ADM-005).
  const DRAFT = "0123456789abcdefghjkmnpqrs";
  it.each([
    ["https://evil.example/admin", undefined, "/"],
    ["//evil.example/admin", undefined, "/"],
    ["/\\evil.example", undefined, "/"],
    ["/%2F%2Fevil.example", undefined, "/"],
    ["javascript:alert(1)", undefined, "/"],
    ["/administrator", DRAFT, "/"],
    ["/where", undefined, "/"],
    ["/admin/agents/r1", DRAFT, `/admin/agents/r1?stepped=1&draft=${DRAFT}`],
    ["/admin/accounts?page=2", DRAFT, `/admin/accounts?page=2&stepped=1&draft=${DRAFT}`],
    ["/admin/agents/r1", "<img src=x>", "/admin/agents/r1?stepped=1"],
    ["/account/password", undefined, "/account/password?stepped=1"],
    ["/account/factors", undefined, "/account/factors?stepped=1"],
    ["/declassifications/d1", undefined, "/declassifications/d1?stepped=1"],
    ["/hidden/iv_1", undefined, "/hidden/iv_1?stepped=1"],
    ["/restore-requests/r1", undefined, "/restore-requests/r1?stepped=1"],
  ])("a TOTP step-up with return_to %s (draft %s) returns to %s", async (returnTo, draft, location) => {
    const { secret, b } = await factored("ret");
    w.clock.advance(11 * 60);
    const page = await b.req("GET", `/stepup?return_to=${encodeURIComponent(returnTo)}${draft ? `&draft=${encodeURIComponent(draft)}` : ""}`);
    expect(page.body).not.toContain("evil.example");
    expect(page.body).not.toContain("<img");
    // A way back that is not a step-up: Cancel goes to the page the person came from, when that is a page this flow may return to, else to Home (no band here).
    expect(page.body).toContain(`<p><a href="${location.replace(/[?&]stepped=1(&draft=\w+)?$/, "")}">Cancel</a></p>`);
    expect(page.body).not.toContain("<header");
    const res = await b.req("POST", "/stepup", { code: w.code(secret), return_to: returnTo, ...(draft ? { draft } : {}) });
    expect(res.statusCode).toBe(303);
    expect(res.headers["location"]).toBe(location);
  });

  it("the admin lead says where the person returns to; a held factor's page has the recovery or reset copy", async () => {
    const { b } = await factored("lead");
    const page = await b.req("GET", "/stepup?return_to=%2Fadmin%2Fgroups");
    expect(page.body).toContain("Confirm it is you to continue. You then return to the page you were on.");
    const held = await b.req("GET", `/stepup/held?until=${encodeURIComponent(new Date(w.clock.now().getTime() + 3_600_000).toISOString())}`);
    expect(held.body).toContain("It was added after a recovery or a reset of this account, so for now it signs you in but does not unlock approvals or administration.");
    expect(held.body).toContain("Until then, another steward or administrator can do this for you, or you can use a factor you added before.");
  });

  it("a wrong code, a replayed code and a code in a wait do not open the window", async () => {
    const { h, secret, b } = await factored("wrongcode");
    w.clock.advance(11 * 60);
    await b.req("GET", "/stepup");
    expect((await b.req("POST", "/stepup", { code: "000000" })).statusCode).toBe(401);
    expect(await fresh(b)).toBe(false);
    // The sign-in code's step is used: presenting that same code again is refused.
    expect((await b.req("POST", "/stepup", { code: w.code(secret, -22) })).statusCode).toBe(401);
    expect((await w.guardRow(h))?.["factor_failures"]).toBeGreaterThanOrEqual(1);
    expect(await fresh(b)).toBe(false);
  });

  it("a password, a new password sign-in or a session cookie never start the window", async () => {
    const { name, b } = await factored("notpassword");
    w.clock.advance(11 * 60);
    const again = w.browser("10.6.6.6");
    expect((await again.signin(name, PASSWORD)).statusCode).toBe(200); // the code page, no session
    expect(again.session()).toBeUndefined();
    await b.req("GET", "/");
    expect(await fresh(b)).toBe(false);
  });

  it("step-up needs a session and the anti-CSRF token, and a recovery session never reaches it", async () => {
    const { h, secret } = await factored("guarded");
    const anon = w.browser();
    expect((await anon.req("GET", "/stepup")).statusCode).toBe(302);
    await anon.req("GET", "/signin");
    expect((await anon.req("POST", "/stepup", { code: w.code(secret) })).statusCode).toBe(403);
    // A recovery session exists in the table, but the human page getter does not return it.
    const rec = await w.sessions.createPageSession(h as never, { kind: "recovery", factorKind: "recovery_code", expiresAt: new Date(w.clock.now().getTime() + 600_000) });
    expect(await w.sessions.getPageSession(rec.cookie)).toBeNull();
    expect((await w.sessions.getRecoverySession(rec.cookie))?.kind).toBe("recovery");
    const b = w.browser();
    b.jar.set(SESSION_COOKIE, rec.cookie);
    expect((await b.req("GET", "/stepup")).statusCode).toBe(302);
    // An expired recovery session is gone for the recovery getter too.
    w.clock.advance(11 * 60);
    expect(await w.sessions.getRecoverySession(rec.cookie)).toBeNull();
  });

  it("requireFresh: fresh, needs_stepup, needs_factor (admins included), needs_recovery, and unavailable for an unreadable record (TC-AUTH-041 d)", async () => {
    const { h, secret, b } = await factored("require");
    const s = (await sessionOf(b))!;
    expect(await requireFresh(s, deps())).toBe("fresh");
    w.clock.advance(11 * 60);
    expect(await requireFresh(s, deps())).toBe("needs_stepup");
    // An admin with no factor: no password-only fallback.
    const adminName = uniq("admin");
    const ah = await w.mkUser(adminName, { admin: true });
    const ab = w.browser();
    await ab.signin(adminName, PASSWORD);
    expect(await requireFresh((await sessionOf(ab))!, deps())).toBe("needs_factor");
    // A recovery session.
    const rec = await w.sessions.createPageSession(h as never, { kind: "recovery", factorKind: "recovery_code" });
    expect(await requireFresh((await w.sessions.getRecoverySession(rec.cookie))!, deps())).toBe("needs_recovery");
    // TOTP disabled and nothing else: recovery.
    await w.k.db.pool.query("insert into account_guard (subject, kind, totp_disabled) values ($1, 'person', true) on conflict (subject) do update set totp_disabled = true", [h]);
    expect(await requireFresh(s, deps())).toBe("needs_recovery");
    await w.k.db.pool.query("update account_guard set totp_disabled = false where subject = $1", [h]);
    // An unreadable record is unavailable, never "no factor".
    await w.k.db.pool.query("update account_records set sealed = set_byte(sealed, 20, get_byte(sealed, 20) # 255) where person_handle = $1", [h]);
    expect(await requireFresh(s, deps())).toBe("unavailable");
    void ah;
    void secret;
  });

  it("a step-up held after its code was verified while the holder removes that factor leaves no window on a live session, 20 times (Cass PB1)", async () => {
    for (let i = 0; i < 20; i++) {
      let release: () => void = () => undefined;
      let reached: () => void = () => undefined;
      const held = new Promise<void>((r) => (release = r));
      const arrived = new Promise<void>((r) => (reached = r));
      await w.boot({ throttle: NO_WAIT });
      const { h, secret, b } = await factored(`stepheld${i}`);
      w.clock.advance(11 * 60);
      await w.boot({ throttle: NO_WAIT, step: async () => { reached(); await held; } });
      await b.req("GET", "/stepup");
      const stepping = b.req("POST", "/stepup", { code: w.code(secret, 1) });
      await arrived;
      const removal = w.store.changeRecord(h, async (rec, tx) => {
        rec.totp = null;
        await tx.query("update page_sessions set revoked_at = $2 where revoked_at is null and person_id = (select id from persons where person_handle = $1)", [h, new Date()]);
      });
      await new Promise((r) => setTimeout(r, 50));
      release();
      await stepping;
      expect((await removal).kind).toBe("ok");
      const live = await w.k.db.pool.query("select 1 from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1 and s.revoked_at is null and s.second_factor_at > $2", [h, new Date(w.clock.now().getTime() - 60_000)]);
      expect(live.rowCount, `repetition ${i}`).toBe(0);
    }
    await w.boot({ throttle: NO_WAIT });
  });
});
