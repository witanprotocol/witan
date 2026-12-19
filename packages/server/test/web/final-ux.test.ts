// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The human pages after the final review (BP-26 fix round 1, items U1 to U12): one anti-forgery token per browser, links on the home page, the step-up page by
// factor kind, the setup key, the removal page, the notice text, the status lines and the plain times.
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { notify, type Notice } from "../../src/accounts/notices.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";
import { NO_WAIT, startFactorWorld, PASSWORD, type FactorWorld } from "../helpers/factors.js";
import { describe as describeNotice } from "../../src/web/notices.js";
import { doneLine, steppedLine } from "../../src/web/layout.js";
import { whenText } from "../../src/web/time.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const FACTORS = "/account/factors";
const csrfIn = (body: string): string => /name="csrf" value="([^"]+)"/.exec(body)?.[1] ?? "";

describe("the pages after the final review", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  async function signedIn(opts: { admin?: boolean; totp?: boolean; passkey?: boolean } = {}) {
    const name = uniq("ux");
    const h = await w.mkUser(name, { admin: opts.admin ?? false });
    const secret = opts.totp ? await w.bindTotp(h) : "";
    const b = w.browser();
    const res = await b.signin(name, PASSWORD, opts.totp ? { code: w.code(secret) } : {});
    expect(res.statusCode).toBe(303);
    // A passkey is bound after the sign-in: a person who has one signs in through the passkey ceremony, which these page tests do not need.
    if (opts.passkey) await w.bindPasskey(h, new SoftAuthenticator(), "Work laptop");
    return { name, h, b, secret };
  }

  it("U2: the anti-forgery token is the same on every view, so a form from an older page still works; a wrong token says what happened and where to go", async () => {
    const { b } = await signedIn({ totp: true });
    const first = csrfIn((await b.req("GET", FACTORS)).body);
    const second = csrfIn((await b.req("GET", FACTORS)).body);
    expect(first).not.toBe("");
    expect(second).toBe(first);
    // A form of the first view, posted after the second view was loaded: not refused.
    const out = await b.req("POST", `${FACTORS}/totp/start`, {});
    expect(out.statusCode).toBe(200);
    // A token the browser never held.
    const bad = await w.app.inject({ method: "POST", url: `${FACTORS}/totp/start`, headers: { cookie: b.cookieHeader(), "content-type": "application/x-www-form-urlencoded" }, payload: "csrf=nope" });
    expect(bad.statusCode).toBe(403);
    expect(bad.body).toContain("Nothing was changed");
    expect(bad.body).toContain('href="/"');
  });

  it("U2: a token the cookie holds in a wrong shape is replaced", async () => {
    const { b } = await signedIn({ totp: true });
    const before = b.jar.get("__Host-witan_csrf");
    await b.req("GET", FACTORS);
    expect(b.jar.get("__Host-witan_csrf")).toBe(before ?? b.jar.get("__Host-witan_csrf"));
    b.jar.set("__Host-witan_csrf", "short");
    const page = await b.req("GET", FACTORS);
    expect(csrfIn(page.body)).not.toBe("short");
    expect(csrfIn(page.body)).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("U4: the home page links to the second factors for everyone, and to the approval queue and requests only for an admin or steward, with a sign-out button", async () => {
    const member = await signedIn();
    const home = await member.b.req("GET", "/");
    expect(home.body).toContain('href="/account/factors"');
    expect(home.body).not.toContain('href="/approvals"');
    expect(home.body).toContain('action="/signout"');
    // Home wears the band, which carries the one Sign out; the sign-in page stays bare.
    expect(home.body).toContain('<header class="top">');
    expect(home.body.match(/action="\/signout"/g)).toHaveLength(1);
    expect((await member.b.req("GET", "/signin")).body).not.toContain('<header class="top">');
    // Your account leads to a page with the band, with that place marked current.
    const factors = await member.b.req("GET", FACTORS);
    expect(factors.body).toContain('<a href="/account/factors" aria-current="page">Your account</a>');
    expect(factors.body.match(/action="\/signout"/g)).toHaveLength(1);
    // A refusal on that page (here the 400 for new passwords that differ, which is checked before anything is read) is bare, like every other refusal.
    const totp = await signedIn({ totp: true });
    expect((await totp.b.req("GET", FACTORS)).body).toContain('<header class="top">');
    const mismatch = await totp.b.req("POST", `${FACTORS}/totp/remove`, { current_password: PASSWORD, new_password: "a brand new long passphrase", new_password_again: "another long passphrase" });
    expect(mismatch.statusCode).toBe(400);
    expect(mismatch.body).toContain("The two entries of the new password are not the same.");
    expect(mismatch.body).not.toContain('<header class="top">');
    expect(mismatch.body).not.toContain('class="skip"');
    // So does the page of notices (a person with an unread notice is sent to it at sign-in).
    const c = await w.k.db.pool.connect();
    try {
      await c.query("begin");
      await notify(c, { recipients: [member.h], subject: member.h, kind: "factor_bound", actorRole: "holder", at: new Date() });
      await c.query("commit");
    } finally {
      c.release();
    }
    const notices = await member.b.req("GET", "/notices");
    expect(notices.statusCode).toBe(200);
    expect(notices.body).toContain('<header class="top">');
    expect(notices.body.match(/action="\/signout"/g)).toHaveLength(1);
    const admin = await signedIn({ admin: true, totp: true });
    const adminHome = await admin.b.req("GET", "/");
    expect(adminHome.body).toContain('href="/approvals"');
    expect(adminHome.body).toContain('href="/declassifications"');
  });

  it("U5: step-up offers a code field to a person with an authenticator app, and only the passkey to a person with a passkey alone; the wrong-code line gives a next step", async () => {
    const app = await signedIn({ totp: true });
    const appPage = await app.b.req("GET", "/stepup");
    expect(appPage.body).toContain("6-digit code");
    expect(appPage.body).toContain('name="code"');
    // BP-38 U5n: an account with an authenticator app and no passkey is not offered the passkey.
    expect(appPage.body).not.toContain('data-passkey="stepup"');
    const wrong = await app.b.req("POST", "/stepup", { code: "000000", return_to: "/" });
    expect(wrong.statusCode).toBe(401);
    expect(wrong.body).toContain("That code was not accepted. Wait for the next code in your app and try again.");
    expect(wrong.body).toContain('aria-invalid="true"');
    const key = await signedIn({ passkey: true });
    const keyPage = await key.b.req("GET", "/stepup");
    expect(keyPage.body).not.toContain('name="code"');
    expect(keyPage.body).toContain("Use your passkey");
    expect(keyPage.body).toContain("data-passkey=\"stepup\"");
    expect(keyPage.body).toContain('name="csrf"');
  });

  it("U9: the TOTP setup page shows the setup key in groups of four, the same secret as the address, and the account and issuer", async () => {
    const { b, name } = await signedIn();
    await b.req("GET", FACTORS);
    const start = await b.req("POST", `${FACTORS}/totp/start`, {});
    expect(start.statusCode).toBe(200);
    const key = /<code class="setup-key">([^<]+)<\/code>/.exec(start.body)?.[1] ?? "";
    expect(key).toMatch(/^([A-Z2-7]{4} )+[A-Z2-7]{1,4}$/);
    const uriSecret = /secret=([A-Z2-7]+)/.exec(start.body)?.[1] ?? "";
    expect(key.replace(/ /g, "")).toBe(uriSecret);
    expect(start.body).toContain(`Account: ${name}`);
    expect(start.body).toContain("Issuer: Witan");
    expect(start.body).toContain("Scan the QR code");
  });

  it("U12 and U10: removal goes through a page that says what it does; the last factor gets the stronger text; the list names each button; the status line follows", async () => {
    const { b, h } = await signedIn({ totp: true, passkey: true });
    const list = await b.req("GET", FACTORS);
    expect(list.body).toContain("Remove authenticator app");
    expect(list.body).toContain("Remove passkey Work laptop");
    const confirmApp = await b.req("GET", `${FACTORS}/totp/remove`);
    expect(confirmApp.statusCode).toBe(200);
    expect(confirmApp.body).toContain("Remove authenticator app?");
    expect(confirmApp.body).not.toContain("This is your last second factor");
    expect(confirmApp.body).toContain('class="danger"');
    expect(confirmApp.body).toContain("Cancel");
    // A removal that needs no new password shows no password field, so a browser never sends one (BP-44: such a removal refuses a password).
    expect(confirmApp.body).not.toMatch(/name="(current_password|new_password|new_password_again)"/);
    const removed = await b.req("POST", `${FACTORS}/totp/remove`, {});
    expect(removed.statusCode).toBe(303);
    expect(removed.headers["location"]).toBe(`${FACTORS}?done=factor_removed`);
    const after = await b.req("GET", String(removed.headers["location"]));
    expect(after.body).toContain('role="status"');
    expect(after.body).toContain("The second factor was removed.");
    const rec = await w.store.openRecord(h);
    const ref = rec.kind === "ok" ? (rec.record.passkeys[0]?.ref ?? "") : "";
    const confirmLast = await b.req("GET", `${FACTORS}/${ref}/remove`);
    expect(confirmLast.body).toContain("This is your last second factor");
    expect((await b.req("GET", `${FACTORS}/nope/remove`)).statusCode).toBe(404);
    await b.req("POST", `${FACTORS}/${ref}/remove`, {});
    const empty = await b.req("GET", FACTORS);
    expect(empty.body).toContain("Recovery codes work only while you have a second factor.");
    expect(empty.body).not.toMatch(/\d+ recovery codes? unused/);
  });

  it("U6: the factors page says that an authenticator app was turned off, to its signed-in holder", async () => {
    const { b, h, secret } = await signedIn({ totp: true });
    expect(secret).not.toBe("");
    await w.k.db.pool.query("insert into account_guard (subject, kind, totp_disabled) values ($1, 'person', true) on conflict (subject) do update set totp_disabled = true", [h]);
    const page = await b.req("GET", FACTORS);
    expect(page.body).toContain("turned off after too many wrong codes");
    expect(page.body).toContain("Replace your authenticator app");
  });

  it("Q2: an unexpected failure on a human page answers with a human page and the same status; a JSON route keeps its JSON", async () => {
    const { b } = await signedIn({ totp: true });
    const spy = vi.spyOn(w.store, "openRecord").mockRejectedValueOnce(new Error("boom with a statement: select secret"));
    const page = await b.req("GET", FACTORS);
    spy.mockRestore();
    expect(page.statusCode).toBe(500);
    expect(page.headers["content-type"]).toContain("text/html");
    expect(page.body).toContain("That did not work");
    expect(page.body).not.toContain("boom");
    expect(page.body).not.toContain('"error"');
    expect(page.headers["content-security-policy"]).toContain("script-src 'self'");
    const json = await b.json("/webauthn/options", { purpose: "nonsense" });
    expect(json.headers["content-type"]).toContain("application/json");
  });

  it("U3: a status line is one of a fixed set of texts, picked by a key; an unknown key shows nothing, and the step-up cue names what is left", () => {
    expect(doneLine({ done: "published" }).value).toContain('role="status"');
    expect(doneLine({ done: "<script>" }).value).toBe("");
    expect(doneLine({ done: ["published"] }).value).toBe("");
    expect(doneLine({ done: "__proto__" }).value).toBe("");
    expect(doneLine(undefined).value).toBe("");
    expect(steppedLine({ stepped: "1" }, "Now choose Confirm.").value).toContain("You confirmed it is you. Now choose Confirm.");
    expect(steppedLine({ stepped: "0" }, "x").value).toBe("");
  });

  it("U7 and U8: a notice reads as 'you', with the day and the time, says what to do, names no account; the time is for people", () => {
    const at = new Date("2026-12-06T07:13:00Z");
    expect(whenText(at)).toBe("6 December 2026 at 07:13\u00a0UTC");
    const own: Notice = { id: "x", kind: "recovery_used", actorRole: "holder", aboutSelf: true, createdAt: at };
    expect(describeNotice(own)).toBe("A recovery code was used to sign in to your account, by you, on 6 December 2026 at 07:13\u00a0UTC. If this was not you, tell an administrator now.");
    const cap = describeNotice({ ...own, kind: "factor_disabled", actorRole: "system" });
    expect(cap).toContain("Your authenticator app was turned off");
    expect(cap).toContain("Someone may know your password");
    const other = describeNotice({ ...own, aboutSelf: false });
    expect(other).toContain("another account");
    expect(other).not.toContain("your account");
    // The admin account actions of slice 3 (plan Task 8, Uma I4): each reads to its holder as done by an administrator, and to anyone else names no account.
    const slice3 = {
      admin_granted: "You were made an administrator, by an administrator, on",
      admin_removed: "You are no longer an administrator, by an administrator, on",
      account_enabled: "Your account was turned back on, by an administrator, on",
      account_disabled: "Your account was turned off, by an administrator, on",
      signed_out_everywhere: "You were signed out everywhere, by an administrator, on",
    } as const;
    for (const [kind, start] of Object.entries(slice3) as Array<[keyof typeof slice3, string]>) {
      expect(describeNotice({ ...own, kind, actorRole: "admin" }).startsWith(start)).toBe(true);
      const about = describeNotice({ ...own, kind, actorRole: "admin", aboutSelf: false });
      expect(about).toMatch(/^Another account/);
      expect(about).not.toMatch(/\byour?\b/i);
    }
  });
});
