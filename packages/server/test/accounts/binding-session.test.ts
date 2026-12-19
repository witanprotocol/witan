// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The binding session of REQ-SEC-063 (TC-AUTH-031 (e), second run): a password-only sign-in with a password shorter than 15 code points, for an account with no
// second factor, opens a session that may bind a first second factor and show its recovery codes, and nothing else. Every human page route is walked with it.
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { HUMAN_PAGES } from "../../src/web/pages.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";
import { setTestPassword, hashOf } from "../helpers/accounts.js";
import { notify } from "../../src/accounts/notices.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const SHORT = "short-pw";
const NEW_PASSWORD = "a brand new long passphrase";
/** The only routes a binding session may use (REQ-SEC-063): binding a first factor, and ending itself. */
const ALLOWED = new Set(["GET /account/factors", "POST /account/factors/totp/start", "POST /account/factors/totp/confirm", "POST /signout"]);

describe("the binding session (REQ-SEC-063)", () => {
  let w: FactorWorld;
  const pool = () => w.k.db.pool;
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  async function binding(opts: { admin?: boolean } = {}) {
    const name = uniq("bind");
    const h = await w.mkUser(name, opts);
    await setTestPassword(w.store, h, SHORT);
    const b = w.browser();
    const res = await b.signin(name, SHORT);
    // It goes to the page that binds a factor: no return address, no notices page.
    expect(res.statusCode).toBe(303);
    expect(res.headers["location"]).toBe("/account/factors");
    const session = await w.sessions.getPageOrBindingSession(b.session() ?? "");
    expect(session?.factorKind).toBeNull();
    expect(session?.binding).toBe(true); // the record's flag is unset: a short password opens only a binding session
    await b.req("GET", "/account/factors"); // the anti-forgery token
    return { name, h, b };
  }
  const passwordHash = (h: string) => hashOf(w.store, h);
  const urlOf = (path: string): string => path.replace(/:[a-z]+/g, "totp");

  it("every other page route refuses it: nothing is shown, changed, issued or signed", async () => {
    const { b, h } = await binding();
    const before = await passwordHash(h);
    const routes = [...HUMAN_PAGES.values()].filter((p) => p.session === "page" && !ALLOWED.has(`${p.method} ${p.path}`));
    expect(routes.length).toBeGreaterThan(8);
    const walked: string[] = [];
    for (const p of routes) {
      const url = urlOf(p.path);
      const res = p.method === "GET" ? await b.req("GET", url) : await b.req("POST", url, { new_password: NEW_PASSWORD, code: "000000", return_to: "/", version: "x", proposal: "x", requirement: "x" });
      walked.push(`${p.method} ${p.path} ${res.statusCode}`);
      if (p.path === "/") {
        // The home page treats it as not signed in.
        expect(res.body, p.path).not.toContain("You are signed in");
        continue;
      }
      expect([302, 303, 400, 403, 404], `${p.method} ${p.path} answered ${res.statusCode}`).toContain(res.statusCode);
      // An admin path sends a binding session to its own page (REQ-SEC-082 item 2); every other page to sign-in.
      const own = p.path === "/admin" || p.path.startsWith("/admin/") ? /^\/account\/factors\?notice=admin$/ : /^\/signin/;
      if (res.statusCode === 302 || res.statusCode === 303) expect(String(res.headers["location"]), p.path).toMatch(own);
      expect(res.body, p.path).not.toMatch(/code=[A-Za-z0-9_-]{10,}/);
    }
    expect(walked.length).toBe(routes.length);
    expect(await passwordHash(h)).toBe(before);
    expect((await pool().query("select 1 from oauth_codes oc join persons p on p.id = oc.person_id where p.person_handle = $1", [h])).rowCount).toBe(0);
  });

  it("the password requests of the declaration are refused with it (REQ-SEC-080 item 1), the factor list offers no removal, and the passkey ceremony is open for registration only", async () => {
    const { b, h } = await binding();
    const page = await b.req("GET", "/account/factors");
    expect(page.statusCode).toBe(200);
    expect(page.body).not.toContain("/remove");
    expect(page.body).not.toContain("/account/recovery-codes");
    expect(page.body).toContain("can only add your first second factor");
    // A restricted session keeps the bare page: no band.
    expect(page.body).not.toContain('<header class="top">');
    const before = await passwordHash(h);
    for (const path of ["/account/factors/totp/remove", "/account/factors/pk_x/remove"]) {
      expect((await b.req("POST", path, { new_password: NEW_PASSWORD })).statusCode, path).toBe(403);
      expect((await b.req("GET", path)).statusCode, path).toBe(403);
    }
    expect(await passwordHash(h)).toBe(before);
    expect((await b.json("/webauthn/options", { purpose: "register" })).statusCode).toBe(200);
    for (const purpose of ["stepup", "signin"]) expect((await b.json("/webauthn/options", { purpose })).statusCode, purpose).toBeGreaterThanOrEqual(400);
  });

  it("it binds a first authenticator app and shows its codes; then it still removes nothing, sets no password and issues no other set; the factor then signs in with the short password", async () => {
    const { b, h, name } = await binding();
    expect((await b.req("POST", "/account/factors/totp/start", {})).statusCode).toBe(200);
    const pending = (await w.store.openRecord(h)) as { kind: string; record?: { pendingTotp?: { secret: string } | null } };
    const secret = pending.record?.pendingTotp?.secret ?? "";
    expect(secret).not.toBe("");
    const confirm = await b.req("POST", "/account/factors/totp/confirm", { code: w.code(secret) });
    expect(confirm.statusCode).toBe(200);
    expect(confirm.body).toMatch(/\b[0-9A-HJKMNP-TV-Z]{4}(?:-[0-9A-HJKMNP-TV-Z]{4}){3}\b/);
    const hash = await passwordHash(h);
    expect((await b.req("POST", "/account/factors/totp/remove", { new_password: NEW_PASSWORD })).statusCode).toBe(403);
    expect((await b.req("POST", "/account/recovery-codes", {})).statusCode).toBe(403);
    expect(await passwordHash(h)).toBe(hash);
    expect(((await w.store.openRecord(h)) as { record?: { totp: unknown } }).record?.totp).not.toBeNull();
    // Afterwards the short password with a later code of that factor signs in.
    w.clock.advance(31);
    expect((await w.browser().signin(name, SHORT, { code: w.code(secret) })).statusCode).toBe(303);
  });

  it("it ends 10 minutes after the sign-in, and it may sign out", async () => {
    const { b } = await binding();
    expect((await b.req("POST", "/signout", {})).statusCode).toBe(303);
    expect(b.session()).toBeUndefined();
    const again = await binding();
    w.clock.advance(10 * 60 + 1);
    expect(await w.sessions.getPageOrBindingSession(again.b.session() ?? "")).toBeNull();
  });

  // ---- BP-35 (plan Task 9): the sign-out scope (REQ-SEC-016, Kai B2), the binding notices (REQ-SEC-063, REQ-SEC-076 item 5), the way in (Uma I2) ----

  /** Every revocation of the account's OAuth families and other kinds runs through the registered revokers; this one records the handles it was run for. */
  const revokerRuns = (): string[] => {
    const runs: string[] = [];
    w.sessions.addRevoker(async (handle) => {
      runs.push(handle);
    });
    return runs;
  };
  const recipients = async (h: string, kind: string): Promise<string[]> =>
    (await pool().query<{ p: string }>("select person_handle as p from notices where subject_handle = $1 and kind = $2 order by 1", [h, kind])).rows.map((r) => r.p);
  const admins = async (): Promise<string[]> =>
    (await pool().query<{ h: string }>("select p.person_handle as h from users u join persons p on p.id = u.person_id where u.is_admin and u.status = 'active' order by 1")).rows.map((r) => r.h);
  const bindTotpIn = async (b: ReturnType<FactorWorld["browser"]>, h: string): Promise<void> => {
    await b.req("GET", "/account/factors");
    expect((await b.req("POST", "/account/factors/totp/start", {})).statusCode).toBe(200);
    const pending = (await w.store.openRecord(h as never)) as { record?: { pendingTotp?: { secret: string } | null } };
    expect((await b.req("POST", "/account/factors/totp/confirm", { code: w.code(pending.record?.pendingTotp?.secret ?? "") })).statusCode).toBe(200);
  };

  it("a binding session's sign-out ends that session only: another page session and the OAuth families stay live", async () => {
    const { b, h } = await binding();
    const other = await w.sessions.createPageSession(h as never, {});
    const runs = revokerRuns();
    expect((await b.req("POST", "/signout", {})).statusCode).toBe(303);
    expect(await w.sessions.getPageSession(other.cookie)).not.toBeNull();
    expect(await w.liveSessions(h)).toBe(1);
    expect(runs).toEqual([]);
  });

  it("a recovery session's sign-out revokes that recovery session server-side and leaves the others live", async () => {
    const h = await w.mkUser(uniq("rec"));
    const other = await w.sessions.createPageSession(h, {});
    const rec = await w.sessions.createPageSession(h, { kind: "recovery" });
    const runs = revokerRuns();
    const b = w.browser();
    await b.req("GET", "/signin");
    b.jar.set("__Host-witan_session", rec.cookie);
    expect((await b.req("POST", "/signout", {})).statusCode).toBe(303);
    expect(await w.sessions.getRecoverySession(rec.cookie)).toBeNull();
    expect(await w.sessions.getPageSession(other.cookie)).not.toBeNull();
    expect(runs).toEqual([]);
  });

  it("a full session's sign-out revokes every session of the account and runs every revoker", async () => {
    const name = uniq("full");
    const h = await w.mkUser(name);
    const other = await w.sessions.createPageSession(h, {});
    const runs = revokerRuns();
    const b = w.browser();
    expect((await b.signin(name, "a long enough passphrase")).statusCode).toBe(303);
    await b.req("GET", "/");
    expect((await b.req("POST", "/signout", {})).statusCode).toBe(303);
    expect(await w.sessions.getPageSession(other.cookie)).toBeNull();
    expect(await w.liveSessions(h)).toBe(0);
    expect(runs).toEqual([h]);
  });

  it("a member's binding in a binding session reaches every admin; in an ordinary session only the holder", async () => {
    const { b, h } = await binding();
    await bindTotpIn(b, h);
    expect(await recipients(h, "factor_bound")).toEqual([...new Set([h, ...(await admins())])].sort());
    const name = uniq("member");
    const m = await w.mkUser(name);
    const mb = w.browser();
    expect((await mb.signin(name, "a long enough passphrase")).statusCode).toBe(303);
    await bindTotpIn(mb, m);
    expect(await recipients(m, "factor_bound")).toEqual([m]);
    expect(await recipients(m, "first_factor_privileged")).toEqual([]);
  });

  it("an admin's first binding reaches every admin once: the holder reads the plain notice, the other admins the privileged one (#99)", async () => {
    const name = uniq("adm");
    const a = await w.mkUser(name, { admin: true });
    await w.mkUser(uniq("boss"), { admin: true });
    const ab = w.browser();
    expect((await ab.signin(name, "a long enough passphrase")).statusCode).toBe(303);
    await bindTotpIn(ab, a);
    expect(await recipients(a, "factor_bound")).toEqual([a]);
    expect(await recipients(a, "first_factor_privileged")).toEqual((await admins()).filter((h) => h !== a));
    // One notice per person for the one factor added, whoever they are.
    const perPerson = (await pool().query<{ p: string; n: number }>("select person_handle as p, count(*)::int as n from notices where subject_handle = $1 group by 1", [a])).rows;
    expect(perPerson.map((r) => r.n)).toEqual(perPerson.map(() => 1));
    expect(perPerson.map((r) => r.p).sort()).toEqual(await admins());
  });

  it("an admin's first binding in a binding session reaches every other admin once, with the privileged notice only, and the holder with the plain one (#99)", async () => {
    await w.mkUser(uniq("boss"), { admin: true });
    await w.mkUser(uniq("boss"), { admin: true });
    const { b, h } = await binding({ admin: true });
    await bindTotpIn(b, h);
    const others = (await admins()).filter((a) => a !== h);
    expect(others.length).toBeGreaterThanOrEqual(2);
    expect(await recipients(h, "factor_bound")).toEqual([h]);
    expect(await recipients(h, "first_factor_privileged")).toEqual(others);
    const perPerson = (await pool().query<{ p: string; n: number }>("select person_handle as p, count(*)::int as n from notices where subject_handle = $1 group by 1 order by 1", [h])).rows;
    expect(perPerson).toEqual([...new Set([h, ...others])].sort().map((p) => ({ p, n: 1 })));
  });

  it("Home shows Administration first to an enabled admin, and never to a member or a disabled admin", async () => {
    const home = async (h: string): Promise<string> => {
      const s = await w.sessions.createPageSession(h as never, {});
      const b = w.browser();
      b.jar.set("__Host-witan_session", s.cookie);
      const res = await b.req("GET", "/");
      expect(res.statusCode).toBe(200);
      return res.body;
    };
    const a = await w.mkUser(uniq("adm"), { admin: true });
    const body = await home(a);
    expect(body).toMatch(/<ul>\s*<li><a href="\/admin">Administration<\/a><\/li>/);
    expect(await home(await w.mkUser(uniq("mem")))).not.toContain('href="/admin"');
    const off = await w.mkUser(uniq("off"), { admin: true });
    const s = await w.sessions.createPageSession(off, {});
    await pool().query("update users u set status = 'disabled' from persons p where p.id = u.person_id and p.person_handle = $1", [off]);
    const b = w.browser();
    b.jar.set("__Host-witan_session", s.cookie);
    expect((await b.req("GET", "/")).body).not.toContain('href="/admin"');
  });

  it("through the real services: an admin reaches the overview and the alerts, and reads a notice about another account by name with a link; demoted, 'another account' (REQ-PRIN-026 exception 2)", async () => {
    const a = await w.mkUser(uniq("adm"), { admin: true });
    const name = uniq("mina");
    const m = await w.mkUser(name);
    const c = await pool().connect();
    try {
      await c.query("begin");
      await notify(c, { recipients: [a], subject: m, kind: "factor_disabled", actorRole: "holder", at: new Date() });
      await c.query("commit");
    } finally {
      c.release();
    }
    const s = await w.sessions.createPageSession(a, {});
    const b = w.browser();
    b.jar.set("__Host-witan_session", s.cookie);
    const overview = await b.req("GET", "/admin");
    expect(overview.statusCode).toBe(200);
    expect(overview.body).toContain("No email channel is set up.");
    // No second factor yet: the change status says so (Uma 3.3).
    expect(overview.body).toContain("You need a second factor before you can make most changes.");
    expect((await b.req("GET", "/admin/alerts")).statusCode).toBe(200);
    const named = await b.req("GET", "/notices");
    expect(named.body).toContain(`An authenticator app of ${name}&#39;s account was turned off after too many wrong codes on `);
    expect(named.body).toContain(`<a href="/admin/accounts/${m}">Open ${name}&#39;s account</a>`);
    await pool().query("update users u set is_admin = false from persons p where p.id = u.person_id and p.person_handle = $1", [a]);
    const plain = await b.req("GET", "/notices");
    expect(plain.body).toContain("An authenticator app of another account was turned off after too many wrong codes");
    expect(plain.body).not.toContain(name);
  });
});
