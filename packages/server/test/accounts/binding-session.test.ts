// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The binding session of REQ-SEC-063 (TC-AUTH-031 (e), second run): a password-only sign-in with a password shorter than 15 code points, for an account with no
// second factor, opens a session that may bind a first second factor and show its recovery codes, and nothing else. Every human page route is walked with it.
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { HUMAN_PAGES } from "../../src/web/pages.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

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

  async function binding() {
    const name = uniq("bind");
    const h = await w.mkUser(name);
    await pool().query("update users set password_hash = $2 where person_id = (select id from persons where person_handle = $1)", [h, `h:${SHORT}`]);
    const b = w.browser();
    const res = await b.signin(name, SHORT);
    // It goes to the page that binds a factor: no return address, no notices page.
    expect(res.statusCode).toBe(303);
    expect(res.headers["location"]).toBe("/account/factors");
    const session = await w.sessions.getPageOrBindingSession(b.session() ?? "");
    expect(session?.factorKind).toBeNull();
    expect(session?.passwordLongEnough).toBe(false);
    await b.req("GET", "/account/factors"); // the anti-forgery token
    return { name, h, b };
  }
  const passwordHash = async (h: string) =>
    (await pool().query<{ password_hash: string }>("select u.password_hash from users u join persons p on p.id = u.person_id where p.person_handle = $1", [h])).rows[0]?.password_hash;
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
      if (res.statusCode === 302 || res.statusCode === 303) expect(String(res.headers["location"]), p.path).toMatch(/^\/signin/);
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
});
