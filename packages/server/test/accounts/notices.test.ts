// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { adminHandles, notify, NOTICE_KINDS } from "../../src/accounts/notices.js";
import { NO_CHANNEL_WARNING } from "../../src/cli/setup.js";
import { newPersonHandle } from "../../src/directory/builtin.js";
import { CLIENT_ID, PASSWORD, REDIRECT_URI, authorizeUrl, openConsent, pkce, setupOAuth, signIn, type OAuthEnv } from "../helpers/oauth.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

// Next-sign-in notices (BP-26 Task 4; REQ-SEC-062 item 4, REQ-SEC-075 item 2, REQ-SEC-076 item 5, REQ-SEC-077 item 5).
describe("next-sign-in notices", () => {
  let db: TestDb;
  let env: OAuthEnv;
  let ana = "";
  let bea = "";

  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await env?.app.close();
    await db.stop();
  });

  async function addUser(name: string, admin: boolean): Promise<string> {
    const h = newPersonHandle();
    const p = await db.pool.query<{ id: string }>("insert into persons (person_handle) values ($1) returning id", [h]);
    const hash = (await db.pool.query<{ password_hash: string }>("select password_hash from users where username = 'ana'")).rows[0]?.password_hash;
    await db.pool.query("insert into users (person_id, username, password_hash, is_admin) values ($1, $2, $3, $4)", [p.rows[0]?.id, name, hash, admin]);
    return h;
  }
  const write = async (recipients: string[], subject: string, kind: (typeof NOTICE_KINDS)[number] = "factor_bound", actorRole: "holder" | "admin" | "local_operator" = "holder") => {
    const c = await db.pool.connect();
    try {
      await c.query("begin");
      await notify(c, { recipients, subject, kind, actorRole, at: env.clock.now() });
      await c.query("commit");
    } finally {
      c.release();
    }
  };
  const get = (url: string, cookie: string) => env.app.inject({ method: "GET", url, headers: { cookie } });

  beforeEach(async () => {
    await env?.app.close();
    env = await setupOAuth(db);
    await db.pool.query("delete from notices");
    ana = (await db.pool.query<{ person_handle: string }>("select p.person_handle from persons p join users u on u.person_id = p.id where u.username = 'ana'")).rows[0]?.person_handle ?? "";
    bea = await addUser("bea", false);
  });

  const signInTo = async (username: string, returnTo = "/") => {
    const page = await env.app.inject({ method: "GET", url: "/signin" });
    const token = /name="csrf" value="([^"]+)"/.exec(page.body)?.[1] ?? "";
    const csrf = page.cookies.find((c) => c.name === "__Host-witan_csrf")?.value ?? "";
    return env.app.inject({
      method: "POST",
      url: "/signin",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: `__Host-witan_csrf=${csrf}` },
      payload: new URLSearchParams({ csrf: token, username, password: PASSWORD, return_to: returnTo }).toString(),
    });
  };
  const cookieOf = (res: Awaited<ReturnType<typeof signInTo>>) => `__Host-witan_session=${res.cookies.find((c) => c.name === "__Host-witan_session")?.value ?? ""}`;

  it("a sign-in with no notice goes straight on", async () => {
    const res = await signInTo("ana", "/somewhere");
    expect(res.statusCode).toBe(303);
    expect(res.headers["location"]).toBe("/somewhere");
  });

  it("an unread notice is shown at the next sign-in, once per session, and stays until dismissed", async () => {
    await write([ana], ana, "factor_removed", "admin");
    const res = await signInTo("ana", "/somewhere");
    expect(res.headers["location"]).toBe("/notices?return_to=%2Fsomewhere");
    const cookie = cookieOf(res);
    const list = await get("/notices?return_to=%2Fsomewhere", cookie);
    expect(list.statusCode).toBe(200);
    expect(list.body).toContain("A second factor was removed from your account, by an administrator, on ");
    expect(list.body).toContain('<a href="/somewhere">Continue</a>');
    // Continue goes on without dismissing; the session is not sent back to the notice page again.
    expect((await env.app.inject({ method: "GET", url: "/notices?return_to=%2Fsomewhere", headers: { cookie } })).statusCode).toBe(200);
    // The next sign-in shows it again.
    const again = await signInTo("ana");
    expect(again.headers["location"]).toMatch(/^\/notices/);
  });

  it("every kind and role renders, and an event about another account says so", async () => {
    for (const k of NOTICE_KINDS) await write([ana], bea, k, "local_operator");
    const cookie = await signIn(env.app, "ana");
    const list = await get("/notices", cookie);
    expect(list.statusCode).toBe(200);
    expect((list.body.match(/<li>/g) ?? []).length).toBe(NOTICE_KINDS.length);
    expect(list.body).toContain("of another account");
    expect(list.body).toContain("by the person who runs this server, on ");
    expect(list.body).not.toContain("your account");
  });

  it("the notice is shown after an OAuth sign-in, before the consent page, and consent follows once", async () => {
    await write([ana], ana);
    const cookie = await signIn(env.app, "ana");
    const p = pkce();
    const params = { client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" };
    const first = await get(authorizeUrl(params), cookie);
    expect(first.statusCode).toBe(302);
    const loc = String(first.headers["location"]);
    expect(loc.startsWith("/notices?return_to=")).toBe(true);
    expect(new URL(loc, "http://x").searchParams.get("return_to")).toBe(authorizeUrl(params));
    expect((await get(loc, cookie)).statusCode).toBe(200);
    const consent = await openConsent(env.app, cookie, params);
    expect(consent.res.statusCode).toBe(200);
    expect(consent.res.body).toContain("Allow Test Client?");
  });

  it("only the recipient dismisses, with the anti-CSRF token and a full page session", async () => {
    await write([ana], ana);
    await write([bea], ana);
    const anaCookie = await signIn(env.app, "ana");
    const beaCookie = await signIn(env.app, "bea");
    const list = await get("/notices", anaCookie);
    const id = /action="\/notices\/([0-9a-f-]+)\/dismiss"/.exec(list.body)?.[1] ?? "";
    const token = /name="csrf" value="([^"]+)"/.exec(list.body)?.[1] ?? "";
    const csrfCookie = `__Host-witan_csrf=${list.cookies.find((c) => c.name === "__Host-witan_csrf")?.value ?? ""}`;
    const post = (cookie: string, withToken = true) =>
      env.app.inject({
        method: "POST",
        url: `/notices/${id}/dismiss`,
        headers: { "content-type": "application/x-www-form-urlencoded", cookie: `${cookie}; ${csrfCookie}` },
        payload: new URLSearchParams(withToken ? { csrf: token } : {}).toString(),
      });
    expect((await post(anaCookie, false)).statusCode).toBe(403); // no token
    expect((await env.app.inject({ method: "POST", url: `/notices/${id}/dismiss`, headers: { "content-type": "application/x-www-form-urlencoded", cookie: csrfCookie }, payload: new URLSearchParams({ csrf: token }).toString() })).statusCode).toBe(403); // no session
    expect((await post(beaCookie)).statusCode).toBe(404); // another person
    expect((await db.pool.query("select 1 from notices where id = $1 and dismissed_at is null", [id])).rowCount).toBe(1);
    expect((await post(anaCookie)).statusCode).toBe(303);
    expect((await db.pool.query("select 1 from notices where id = $1 and dismissed_at is not null", [id])).rowCount).toBe(1);
    expect((await post(anaCookie)).statusCode).toBe(404); // already dismissed
    expect((await db.pool.query("select 1 from notices where person_handle = $1 and dismissed_at is null", [bea])).rowCount).toBe(1);
  });

  it("an admin added later does not get older notices; every admin of the moment does", async () => {
    const second = await addUser("cleo", true);
    expect(await adminHandles(db.pool)).toEqual([ana, second].sort());
    await write(await adminHandles(db.pool), bea, "factors_reset", "local_operator");
    const late = await addUser("dina", true);
    const rows = await db.pool.query<{ person_handle: string }>("select person_handle from notices order by person_handle");
    expect(rows.rows.map((r) => r.person_handle)).toEqual([ana, second].sort());
    expect(rows.rows.map((r) => r.person_handle)).not.toContain(late);
  });

  it("the table holds no name, secret or address (dump grep), and only the kinds and roles of the enums", async () => {
    await write([ana], bea, "recovery_used", "holder");
    const dump = JSON.stringify((await db.pool.query("select * from notices")).rows);
    for (const c of ["ana", "bea", PASSWORD, "totp", "10."]) expect(dump.replace(/ph_[a-z0-9_-]+/gi, "")).not.toContain(c);
    await expect(db.pool.query("insert into notices (person_handle, subject_handle, kind, actor_role, created_at) values ($1, $1, 'made_up', 'holder', now())", [ana])).rejects.toThrow(/check/);
    await expect(db.pool.query("insert into notices (person_handle, subject_handle, kind, actor_role, created_at) values ($1, $1, 'factor_bound', 'stranger', now())", [ana])).rejects.toThrow(/check/);
  });

  it("row-level security: the app role sees only the recipient's rows, and writing for others needs the notice code", async () => {
    await write([ana], ana);
    await write([bea], bea);
    const c = await db.app.connect();
    try {
      await c.query("begin");
      expect((await c.query("select * from notices")).rows).toHaveLength(0); // no recipient set: nothing visible
      await c.query("select set_config('witan.account', $1, true)", [ana]);
      expect((await c.query("select person_handle from notices")).rows.map((r) => r.person_handle)).toEqual([ana]);
      await expect(c.query("insert into notices (person_handle, subject_handle, kind, actor_role, created_at) values ($1, $1, 'factor_bound', 'holder', now())", [bea])).rejects.toThrow(/row-level security/);
      await c.query("rollback");
      await c.query("begin");
      await expect(c.query("delete from notices")).rejects.toThrow(/permission denied/);
    } finally {
      await c.query("rollback").catch(() => undefined);
      c.release();
    }
  });

  it("setup warns that no out-of-band channel is configured", () => {
    expect(NO_CHANNEL_WARNING).toMatch(/no out-of-band channel/);
    expect(NO_CHANNEL_WARNING).toMatch(/next sign-in/);
    expect(NO_CHANNEL_WARNING).not.toContain("—");
  });
});

// A recovery session shows the notice page but cannot dismiss (Task 4 step 1): there is no recovery session until Task 12 adds one; its test is carried into
// Task 12 (`getRecoverySession` is refused by `/notices/:id/dismiss`, which asks `getPageSession`).
