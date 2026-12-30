// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { FastifyInstance } from "fastify";
import { OffsetClock } from "../src/clock.js";
import { createTestAccount } from "./helpers/accounts.js";
import { createSignInAccount, keyedOrg, wipeAccounts } from "./helpers/keyed-org.js";
import { hashPassword } from "../src/directory/builtin.js";
import { createSessions, type Sessions } from "../src/auth/sessions.js";
import { buildApp } from "../src/http/app.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";
import { assetUrl } from "../src/web/assets.js";

const PASSWORD = "a long enough passphrase";

describe("sign-in page and sessions", () => {
  let db: TestDb;
  let app: FastifyInstance;
  let sessions: Sessions;
  let clock: OffsetClock;

  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await app?.close();
    await db.stop();
  });
  beforeEach(async () => {
    await wipeAccounts(db);
    clock = new OffsetClock();
    sessions = createSessions(db.pool, clock);
    const directory = (await keyedOrg(db)).directory();
    app = buildApp({ cfg: db.cfg, pool: db.pool, directory, sessions, unthrottledSignin: true });
    await createSignInAccount(db, { name: "ana", password: PASSWORD, isAdmin: true });
  });

  /** GET /signin and return the csrf cookie header value and the hidden field value. */
  async function csrf(url = "/signin"): Promise<{ cookie: string; token: string }> {
    const res = await app.inject({ method: "GET", url });
    const token = /name="csrf" value="([^"]+)"/.exec(res.body)?.[1] ?? "";
    const set = res.cookies.find((c) => c.name === "__Host-witan_csrf");
    return { cookie: `__Host-witan_csrf=${set?.value ?? ""}`, token };
  }

  async function post(body: Record<string, string>, cookie: string) {
    return app.inject({
      method: "POST",
      url: "/signin",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie },
      payload: new URLSearchParams(body).toString(),
    });
  }

  it("GET /signin renders a form with a CSRF token", async () => {
    const res = await app.inject({ method: "GET", url: "/signin" });
    expect(res.statusCode).toBe(200);
    expect(res.headers["content-type"]).toContain("text/html");
    expect(res.body).toContain('<form method="post" action="/signin"');
    expect(res.body).toMatch(/name="csrf" value="[A-Za-z0-9_-]{20,}"/);
    // Slice 2d: the page offers passkey sign-in, so it loads the one first-party script and nothing else.
    expect(res.body.match(/<script[^>]*>/g)).toEqual([`<script src="${assetUrl("webauthn.js")}" defer>`]);
    expect(res.headers["cache-control"]).toBe("no-store");
    // DESIGN-B DB-2: the form sits in a panel, first in the source, and the block that says what Witan is follows it (the stylesheet puts it first on screen).
    // Each label is its own element tied to its field, and the page is bare: no band, no skip link.
    expect(res.body).toContain('<body class="signin">');
    expect(res.body.indexOf('<div class="panel">')).toBeLessThan(res.body.indexOf("<form"));
    expect(res.body.indexOf("</form>")).toBeLessThan(res.body.indexOf('<aside class="about">'));
    expect(res.body).toContain('<aside class="about"><p class="lead">The governed company brain.</p>');
    expect(res.body).toContain('<label for="username">Username</label>\n<input id="username" type="text" name="username"');
    expect(res.body).toContain('<label for="password">Password</label>\n<input id="password" type="password" name="password"');
    expect(res.body).not.toContain("<header");
    expect(res.body).not.toContain('class="skip"');
    expect(res.body.match(/<h1\b/g)).toHaveLength(1);
    // The wordmark is not read out before the heading that names the product; the block's words are Mira's; a new colleague with a setup code is shown the way.
    expect(res.body).toMatch(/<p class="brand" aria-hidden="true"><svg class="mark"[^]*?<\/svg><span>Witan<\/span><\/p>/);
    expect(res.body).toContain("<p>One place your AI apps share what your company knows. Access rules set by your administrators decide who can find what.</p>");
    expect(res.body).toContain('<p class="muted">New here and given a setup code? <a href="/setup-account">Set up your account</a></p>');
    expect(res.body.indexOf("passkey-help")).toBeLessThan(res.body.indexOf("New here and given a setup code?"));
    // The wrong password's page is the same page (REQ-SEC-074 item 5): the panel, the labels and the block are there too.
    const { cookie, token } = await csrf();
    const wrong = await post({ csrf: token, username: "ana", password: "not the password", return_to: "/" }, cookie);
    expect(wrong.statusCode).toBe(401);
    expect(wrong.body).toContain('<body class="signin">');
    expect(wrong.body).toContain('<label for="username">Username</label>');
    expect(wrong.body).toContain('<aside class="about">');
  });

  it("shows no notice on a normal build, and the notice it is given on the page and again after a failed sign-in (test build, REQ-SEC-068 item 2)", async () => {
    expect((await app.inject({ method: "GET", url: "/signin" })).body).not.toContain("Test build");
    const notice = "Test build: not for production. It has test-only routes.";
    const testApp = buildApp({ cfg: db.cfg, pool: db.pool, directory: (await keyedOrg(db)).directory(), sessions, notice, unthrottledSignin: true });
    try {
      const res = await testApp.inject({ method: "GET", url: "/signin" });
      expect(res.body).toContain(`role="note">${notice}</p>`);
      const token = /name="csrf" value="([^"]+)"/.exec(res.body)?.[1] ?? "";
      const cookie = `__Host-witan_csrf=${res.cookies.find((c) => c.name === "__Host-witan_csrf")?.value ?? ""}`;
      const failed = await testApp.inject({
        method: "POST",
        url: "/signin",
        headers: { "content-type": "application/x-www-form-urlencoded", cookie },
        payload: new URLSearchParams({ username: "ana", password: "wrong password here", csrf: token }).toString(),
      });
      expect(failed.statusCode).toBe(401);
      expect(failed.body).toContain(notice);
    } finally {
      await testApp.close();
    }
  });

  it("POST /signin with right password sets cookie and redirects to return_to only if same-origin", async () => {
    const a = await csrf();
    const ok = await post(
      { username: "ana", password: PASSWORD, csrf: a.token, return_to: "/authorize?x=1" },
      a.cookie,
    );
    expect(ok.statusCode).toBe(303);
    expect(ok.headers.location).toBe("/authorize?x=1");
    const cookie = ok.cookies.find((c) => c.name === "__Host-witan_session");
    expect(cookie).toMatchObject({ httpOnly: true, secure: true, sameSite: "Lax", path: "/" });
    expect(cookie?.domain).toBeUndefined();
    expect(await sessions.getPageSession(cookie?.value ?? "")).not.toBeNull();
    // The CSRF cookie is cleared on sign-in; a __Host- cookie can only be cleared with Secure.
    expect(ok.cookies.find((c) => c.name === "__Host-witan_csrf")).toMatchObject({ secure: true, path: "/" });

    for (const evil of ["https://evil.example/x", "//evil.example/x", "/\\evil.example", "javascript:alert(1)"]) {
      const b = await csrf();
      const res = await post({ username: "ana", password: PASSWORD, csrf: b.token, return_to: evil }, b.cookie);
      expect(res.statusCode).toBe(303);
      expect(res.headers.location).toBe("/");
    }

    // An absolute URL on our own origin is allowed.
    const c = await csrf();
    const same = await post(
      { username: "ana", password: PASSWORD, csrf: c.token, return_to: "http://localhost:3000/authorize?y=2" },
      c.cookie,
    );
    expect(same.headers.location).toBe("/authorize?y=2");
  });

  it("wrong password shows one generic error", async () => {
    const a = await csrf();
    const wrong = await post({ username: "ana", password: "nope nope nope", csrf: a.token }, a.cookie);
    const b = await csrf();
    const unknown = await post({ username: "ghost", password: "nope nope nope", csrf: b.token }, b.cookie);
    for (const res of [wrong, unknown]) {
      expect(res.statusCode).toBe(401);
      expect(res.body).toContain("Sign-in failed");
      expect(res.body).toContain("If you are sure everything is right, ask an administrator.");
      expect(res.cookies.find((c) => c.name === "__Host-witan_session")).toBeUndefined();
    }
    const strip = (s: string) => s.replace(/value="[^"]*"/g, "");
    expect(strip(wrong.body)).toBe(strip(unknown.body));
  });

  it("rejects a POST without a matching CSRF token", async () => {
    const a = await csrf();
    expect((await post({ username: "ana", password: PASSWORD, csrf: "wrong" }, a.cookie)).statusCode).toBe(403);
    expect((await post({ username: "ana", password: PASSWORD, csrf: a.token }, "")).statusCode).toBe(403);
  });

  it("disabled user cannot sign in", async () => {
    await createTestAccount((await keyedOrg(db)).world({ hash: hashPassword }), { name: "dis", password: PASSWORD, status: "disabled" });
    const a = await csrf();
    const res = await post({ username: "dis", password: PASSWORD, csrf: a.token }, a.cookie);
    expect(res.statusCode).toBe(401);
    expect(res.body).toContain("Sign-in failed");
  });

  it("sign-out deletes the session and revokeSessionsFor is called", async () => {
    const a = await csrf();
    const ok = await post({ username: "ana", password: PASSWORD, csrf: a.token }, a.cookie);
    const token = ok.cookies.find((c) => c.name === "__Host-witan_session")?.value ?? "";
    const session = await sessions.getPageSession(token);
    expect(session).not.toBeNull();
    const spy = vi.spyOn(sessions, "revokeSessionsFor");
    const form = await csrf();
    const out = await app.inject({
      method: "POST",
      url: "/signout",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-witan_session=${token}; ${form.cookie}`,
      },
      payload: new URLSearchParams({ csrf: form.token }).toString(),
    });
    expect(out.statusCode).toBe(303);
    expect(spy).toHaveBeenCalledWith(session?.handle);
    expect(out.cookies.find((c) => c.name === "__Host-witan_session")).toMatchObject({ secure: true, path: "/", value: "" });
    expect(await sessions.getPageSession(token)).toBeNull();
  });

  it("enforces the absolute session lifetime of 24 hours (REQ-SEC-015)", async () => {
    const row = await db.pool.query<{ person_handle: string }>("select person_handle from persons");
    const handle = row.rows[0]?.person_handle as never;
    const { cookie } = await sessions.createPageSession(handle, {});
    expect(await sessions.getPageSession(cookie)).not.toBeNull();
    clock.setTo(new Date(Date.now() + 23 * 3600_000));
    expect(await sessions.getPageSession(cookie)).not.toBeNull();
    clock.setTo(new Date(Date.now() + 24 * 3600_000 + 1000));
    expect(await sessions.getPageSession(cookie)).toBeNull();
  });
});
