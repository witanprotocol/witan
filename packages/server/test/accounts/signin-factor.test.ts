// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { codeFor } from "../../src/accounts/totp.js";
import { registerClient } from "../../src/oauth/clients.js";
import { CLIENT_ID, REDIRECT_URI, authorizeUrl, pkce } from "../helpers/oauth.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

// Sign-in with a second factor (BP-26 Task 6; REQ-SEC-017, REQ-SEC-075, TC-AUTH-038, 039, 042).
describe("sign-in with a TOTP factor", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
    await registerClient(w.k.db.pool, { clientId: CLIENT_ID, name: "Test Client", redirectUris: [REDIRECT_URI] });
  });
  afterAll(async () => {
    await w.stop();
  });
  afterEach(() => vi.restoreAllMocks());

  const sessionRow = async (handle: string) =>
    (await w.k.db.pool.query("select s.* from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1 order by s.created_at desc limit 1", [handle])).rows[0];
  const sessionCount = async (handle: string) =>
    Number((await w.k.db.pool.query<{ n: string }>("select count(*) as n from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1", [handle])).rows[0]?.n);
  const shape = (r: { statusCode: number; body: string }) => ({ status: r.statusCode, body: r.body.replace(/value="[^"]+"/g, 'value="X"') });

  it("an account with no factor signs in with the password alone", async () => {
    const name = uniq("nofactor");
    const h = await w.mkUser(name);
    const b = w.browser();
    const res = await b.signin(name, PASSWORD);
    expect(res.statusCode).toBe(303);
    const row = await sessionRow(h);
    expect(row.factor_kind).toBeNull();
    expect(row.second_factor_at).toBeNull();
  });

  it("the code sent with the password signs in, records the factor and starts the window", async () => {
    const name = uniq("withcode");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    const res = await w.browser().signin(name, PASSWORD, { code: w.code(secret) });
    expect(res.statusCode).toBe(303);
    const row = await sessionRow(h);
    expect(row.factor_kind).toBe("totp");
    expect(new Date(row.second_factor_at).getTime()).toBe(w.clock.now().getTime());
  });

  it("without a code the password step shows the code page, with an attempt cookie and no session; the code then signs in once", async () => {
    const name = uniq("twostep");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    const b = w.browser();
    const first = await b.signin(name, PASSWORD, { return_to: "/somewhere" });
    expect(first.statusCode).toBe(200);
    expect(first.body).toContain('name="code"');
    expect(first.body).toContain('action="/signin/code"');
    // DESIGN-B DB-2: the code page is the sign-in page's layout (panel first in the source, the block after it), with its label tied to its field.
    expect(first.body).toContain('<body class="signin">');
    expect(first.body).toContain('<label for="code">6-digit code from your authenticator app, or a recovery code</label>\n<input id="code" type="text" name="code"');
    expect(first.body.indexOf('<div class="panel">')).toBeLessThan(first.body.indexOf('<aside class="about">'));
    expect(first.body).not.toContain("<header");
    // Browsers compile `pattern` with the v flag, where a bare hyphen in a class is invalid (Q-13).
    const pattern = /name="code"[^>]* pattern="([^"]*)"/.exec(first.body)?.[1] ?? "";
    expect(() => new RegExp(`^(?:${pattern})$`, "v")).not.toThrow();
    expect(new RegExp(`^(?:${pattern})$`, "v").test("ab-12 cd")).toBe(true);
    expect(b.session()).toBeUndefined();
    expect(b.jar.has("__Host-witan_attempt")).toBe(true);
    expect(await sessionCount(h)).toBe(0);
    const attemptCookie = b.jar.get("__Host-witan_attempt") as string;
    const done = await b.req("POST", "/signin/code", { code: w.code(secret) });
    expect(done.statusCode).toBe(303);
    expect(done.headers["location"]).toBe("/somewhere"); // held on the server with the attempt, never carried in the form
    expect(b.session()).toBeDefined();
    expect(b.jar.has("__Host-witan_attempt")).toBe(false);
    // The attempt works once: the same cookie and a fresh code is refused.
    w.clock.advance(30);
    const replay = w.browser();
    replay.jar.set("__Host-witan_attempt", attemptCookie);
    await replay.req("GET", "/signin");
    expect((await replay.req("POST", "/signin/code", { code: w.code(secret) })).statusCode).toBe(401);
    expect(await sessionCount(h)).toBe(1);
  });

  it("a wrong password with any code counts only on the password counter; a right password with a wrong code counts only on the factor counter", async () => {
    const name = uniq("counters");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    await w.boot({ throttle: NO_WAIT });
    const wrongPw = await w.browser().signin(name, "not the password", { code: w.code(secret) });
    expect(wrongPw.statusCode).toBe(401);
    let row = await w.guardRow(h);
    expect([row?.["pw_failures"], row?.["factor_failures"], row?.["totp_last_step"]]).toEqual([1, 0, null]); // the code was never checked
    const wrongCode = await w.browser().signin(name, PASSWORD, { code: w.code(secret, 5) });
    expect(wrongCode.statusCode).toBe(401);
    row = await w.guardRow(h);
    expect([row?.["pw_failures"], row?.["factor_failures"]]).toEqual([0, 1]); // the correct password reset its own counter
    expect(await sessionCount(h)).toBe(0);
    // The two failures look the same to the person at the keyboard.
    expect(shape(wrongPw)).toEqual(shape(wrongCode));
  });

  // TC-AUTH-042 (a), TC-AUTH-030 (e): status, body, headers and cookies set are the same, whichever step was refused.
  const wire = (r: { statusCode: number; body: string; headers: Record<string, unknown>; cookies: Array<{ name: string; value: string }> }) => ({
    status: r.statusCode,
    body: r.body.replace(/value="[^"]+"/g, 'value="X"'),
    cookies: r.cookies.map((c) => `${c.name}=${c.value === "" ? "" : "#"}`),
    headers: Object.fromEntries(Object.entries(r.headers).filter(([k]) => !["date", "set-cookie", "content-length"].includes(k))),
  });

  it("a wrong code at the second step answers exactly like a wrong password: status, body, headers and cookies set (TC-AUTH-042 a)", async () => {
    const name = uniq("same");
    const h = await w.mkUser(name);
    await w.bindTotp(h);
    await w.boot({ throttle: NO_WAIT });
    const wrongPw = await w.browser().signin(name, "not the password", { return_to: "/somewhere" });
    const b = w.browser();
    await b.signin(name, PASSWORD, { return_to: "/somewhere" });
    const wrongCode = await b.req("POST", "/signin/code", { code: "000000" });
    expect(wire(wrongCode)).toEqual(wire(wrongPw));
    // Nor does the answer say that the password was right: the page is the form for the name and the password.
    expect(wrongCode.body).toContain('action="/signin"');
    expect(wrongCode.body).not.toContain('name="code"');
  });

  it("a wrong code puts a wait on the factor counter: the right code during the wait is refused unchecked, and works after it", async () => {
    const name = uniq("wait");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    await w.boot();
    // The password counter has its own wait (30 s); a correct password resets it, so this isolates the factor wait.
    const b = w.browser();
    await b.signin(name, PASSWORD);
    expect((await b.req("POST", "/signin/code", { code: "000000" })).statusCode).toBe(401);
    const during = await b.req("POST", "/signin/code", { code: w.code(secret) });
    expect(during.statusCode).toBe(401);
    expect(await sessionCount(h)).toBe(0);
    expect((await w.guardRow(h))?.["factor_failures"]).toBe(1); // the refused attempt did not count
    expect((await w.guardRow(h))?.["totp_last_step"]).toBeNull(); // and was not checked
    w.clock.advance(31);
    const after = await b.req("POST", "/signin/code", { code: w.code(secret) });
    expect(after.statusCode).toBe(303);
    expect((await w.guardRow(h))?.["factor_failures"]).toBe(0);
    expect(await sessionCount(h)).toBe(1);
  });

  it("the same code twice is refused, the previous step's code is refused after a later one, with a password step between (TC-AUTH-038 b, Kai PB2)", async () => {
    const name = uniq("replay");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    await w.boot({ throttle: NO_WAIT });
    const c = w.code(secret);
    expect((await w.browser().signin(name, PASSWORD, { code: c })).statusCode).toBe(303);
    expect((await w.browser().signin(name, PASSWORD, { code: c })).statusCode).toBe(401); // a successful password step in between changes nothing
    expect((await w.browser().signin(name, PASSWORD, { code: w.code(secret, -1) })).statusCode).toBe(401); // an earlier step, never accepted
    expect((await w.browser().signin(name, PASSWORD, { code: w.code(secret, 1) })).statusCode).toBe(303); // a later step is fine
    expect(await sessionCount(h)).toBe(2);
  });

  it("two parallel sign-ins with one code: exactly one session (TC-AUTH-038 b)", async () => {
    const name = uniq("parallel");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    await w.boot({ throttle: NO_WAIT });
    const c = w.code(secret);
    const res = await Promise.all([w.browser().signin(name, PASSWORD, { code: c }), w.browser().signin(name, PASSWORD, { code: c })]);
    expect(res.map((r) => r.statusCode).sort()).toEqual([303, 401]);
    expect(await sessionCount(h)).toBe(1);
  });

  it("50 parallel wrong codes at the instant a wait ends are checked at most once (TC-AUTH-039 i)", async () => {
    const name = uniq("fifty");
    const h = await w.mkUser(name);
    await w.bindTotp(h);
    await w.boot();
    const b = w.browser();
    await b.signin(name, PASSWORD);
    await b.req("POST", "/signin/code", { code: "111111" });
    expect((await w.guardRow(h))?.["factor_failures"]).toBe(1);
    w.clock.advance(31);
    const attempt = b.jar.get("__Host-witan_attempt") as string;
    const res = await Promise.all(
      Array.from({ length: 50 }, async () => {
        const x = w.browser();
        x.jar.set("__Host-witan_attempt", attempt);
        await x.req("GET", "/signin");
        return x.req("POST", "/signin/code", { code: "222222" });
      }),
    );
    expect(res.every((r) => r.statusCode === 401)).toBe(true);
    expect((await w.guardRow(h))?.["factor_failures"]).toBe(2); // one more, not fifty
  });

  it("the factor counter, the wait and the last step survive a restart (TC-AUTH-039 g)", async () => {
    const name = uniq("restart");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    await w.boot();
    const b = w.browser();
    await b.signin(name, PASSWORD);
    await b.req("POST", "/signin/code", { code: "000000" });
    await w.boot(); // a new server on the same database
    const b2 = w.browser();
    await b2.signin(name, PASSWORD);
    expect((await b2.req("POST", "/signin/code", { code: w.code(secret) })).statusCode).toBe(401); // the wait is still in force
    w.clock.advance(31);
    const ok = await b2.req("POST", "/signin/code", { code: w.code(secret) });
    expect(ok.statusCode).toBe(303);
    await w.boot();
    const b3 = w.browser();
    w.clock.advance(1);
    expect((await b3.signin(name, PASSWORD, { code: codeFor(Buffer.from(secret, "base64url"), Math.floor(w.clock.now().getTime() / 30000)) })).statusCode).toBe(401); // the last step was kept
  });

  it("the code of a disabled TOTP factor gets the wrong-code response, not a session", async () => {
    const name = uniq("disabled");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    await w.boot({ throttle: NO_WAIT });
    await w.k.db.pool.query("insert into account_guard (subject, kind, totp_disabled) values ($1, 'person', true) on conflict (subject) do update set totp_disabled = true", [h]);
    const wrong = await w.browser().signin(name, PASSWORD, { code: "000000" });
    const right = await w.browser().signin(name, PASSWORD, { code: w.code(secret) });
    expect(right.statusCode).toBe(401);
    expect(shape(right)).toEqual(shape(wrong));
    expect(await sessionCount(h)).toBe(0);
    // No password-only sign-in for this account either.
    expect((await w.browser().signin(name, PASSWORD)).body).toContain('name="code"');
  });

  it("every account that has a factor gets the same code page, and an unreadable record is unavailable, never password-only", async () => {
    const a = uniq("pageA");
    const b = uniq("pageB");
    const ha = await w.mkUser(a);
    const hb = await w.mkUser(b);
    await w.bindTotp(ha);
    await w.bindPasskey(hb, new SoftAuthenticator());
    await w.boot({ throttle: NO_WAIT });
    const pa = await w.browser().signin(a, PASSWORD);
    const pb = await w.browser().signin(b, PASSWORD);
    expect(shape(pa)).toEqual(shape(pb));
    // Corrupt the sealed record of ha: the record is opened before the password is checked, and one that does not open answers as a wrong password,
    // the same page as any other refusal, with an alert and no session (REQ-CRYPT-111 item 5, TC-AUTH-030 e); only an outage is "unavailable".
    await w.k.db.pool.query("update account_records set sealed = set_byte(sealed, 20, get_byte(sealed, 20) # 255) where person_handle = $1", [ha]);
    const un = await w.browser().signin(a, PASSWORD, { code: w.code("AAAAAAAAAAAAAAAAAAAAAAAAAAA") });
    expect(un.statusCode).toBe(401);
    expect(shape(un)).toEqual(shape(await w.browser().signin(uniq("nobody"), PASSWORD)));
    expect(await sessionCount(ha)).toBe(0);
    // A wrong password still gets the wrong-password response whatever state the record is in (Cass PI3).
    expect((await w.browser().signin(a, "wrong password")).statusCode).toBe(401);
  });

  it("through the OAuth flow the same table holds: the code step returns to the authorize URL, and consent follows", async () => {
    const name = uniq("oauth");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    await w.boot({ throttle: NO_WAIT });
    const p = pkce();
    const url = authorizeUrl({ client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" });
    const b = w.browser();
    const toSignin = await b.req("GET", url);
    expect(toSignin.statusCode).toBe(302);
    const step1 = await b.signin(name, PASSWORD, { return_to: url });
    expect(step1.statusCode).toBe(200);
    expect((await b.req("GET", url)).statusCode).toBe(302); // no session yet: still sent to sign in
    const step2 = await b.req("POST", "/signin/code", { code: w.code(secret) });
    expect(step2.statusCode).toBe(303);
    expect(step2.headers["location"]).toBe(url);
    expect((await b.req("GET", url)).statusCode).toBe(200);
  });

  it("a session made password-only before a factor was bound gets no authorization code, and must sign in again (Kai PI6)", async () => {
    const name = uniq("late");
    const h = await w.mkUser(name);
    await w.boot({ throttle: NO_WAIT });
    const p = pkce();
    const url = authorizeUrl({ client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" });
    const b = w.browser();
    expect((await b.signin(name, PASSWORD)).statusCode).toBe(303);
    const consent = await b.req("GET", url);
    expect(consent.statusCode).toBe(200);
    const fields = Object.fromEntries([...consent.body.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)].map((m) => [m[1], (m[2] as string).replace(/&#(\d+);/g, (_, n: string) => String.fromCharCode(Number(n)))]));
    await w.bindTotp(h); // the account binds a factor after this session was made
    const gone = await b.req("GET", url);
    expect(gone.statusCode).toBe(302);
    expect(String(gone.headers["location"])).toMatch(/^\/signin/);
    const post = await b.req("POST", "/authorize", { ...(fields as Record<string, string>), decision: "approve" });
    expect(post.statusCode).toBe(403);
    expect(String(post.headers["location"] ?? "")).not.toContain("code=");
  });

  it("the record is opened at every authorization, whatever the session's factors: a session with a factor gets no code once the record row is gone (TC-CRYPT-033 f)", async () => {
    const name = uniq("gone");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    await w.boot({ throttle: NO_WAIT });
    const p = pkce();
    const url = authorizeUrl({ client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" });
    const b = w.browser();
    await b.signin(name, PASSWORD, { code: w.code(secret) });
    const consent = await b.req("GET", url);
    expect(consent.statusCode).toBe(200);
    const fields = Object.fromEntries([...consent.body.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)].map((m) => [m[1], (m[2] as string).replace(/&#(\d+);/g, (_, n: string) => String.fromCharCode(Number(n)))]));
    await w.k.db.pool.query("delete from account_records where person_handle = $1", [h]);
    expect((await b.req("GET", url)).statusCode).toBe(503);
    const post = await b.req("POST", "/authorize", { ...(fields as Record<string, string>), decision: "approve" });
    expect(post.statusCode).toBe(403);
    expect(String(post.headers["location"] ?? "")).not.toContain("code=");
  });

  it("a session made with the factor is accepted by /authorize", async () => {
    const name = uniq("factored");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    await w.boot({ throttle: NO_WAIT });
    const p = pkce();
    const url = authorizeUrl({ client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" });
    const b = w.browser();
    await b.signin(name, PASSWORD, { code: w.code(secret) });
    expect((await b.req("GET", url)).statusCode).toBe(200);
  });

  it("a second browser never skips the code, and no response sets a remember or device cookie", async () => {
    const name = uniq("browsers");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    await w.boot({ throttle: NO_WAIT });
    const b1 = w.browser();
    await b1.signin(name, PASSWORD, { code: w.code(secret) });
    const b2 = w.browser("10.8.8.8");
    const res = await b2.signin(name, PASSWORD);
    expect(res.statusCode).toBe(200); // the code page, whatever b1 holds
    expect(b2.session()).toBeUndefined();
    const names = [...b1.seenCookies, ...b2.seenCookies];
    for (const n of names) expect(["__Host-witan_csrf", "__Host-witan_session", "__Host-witan_attempt"], n).toContain(n);
    expect(names.some((n) => /remember|device|trust/i.test(n))).toBe(false);
    expect(await sessionCount(h)).toBe(1);
  });

  it("logs carry no code, secret or password", async () => {
    const name = uniq("logs");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    await w.boot({ throttle: NO_WAIT });
    const out: string[] = [];
    const grab = (c: unknown) => (out.push(typeof c === "string" ? c : Buffer.from(c as Uint8Array).toString()), true);
    vi.spyOn(process.stdout, "write").mockImplementation(grab as never);
    vi.spyOn(process.stderr, "write").mockImplementation(grab as never);
    for (const m of ["log", "info", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void out.push(a.map(String).join(" ")));
    const good = w.code(secret);
    await w.browser().signin(name, PASSWORD, { code: "654321" });
    await w.browser().signin(name, PASSWORD, { code: good });
    vi.restoreAllMocks();
    const all = out.join("\n");
    for (const c of [secret, good, "654321", PASSWORD]) expect(all).not.toContain(c);
  });

  it("a sign-in held after its code was verified while the holder removes that factor ends with no live session, 20 times (Cass PB1)", async () => {
    for (let i = 0; i < 20; i++) {
      const name = uniq(`race${i}`);
      const h = await w.mkUser(name);
      const secret = await w.bindTotp(h);
      let release: () => void = () => undefined;
      let reached: () => void = () => undefined;
      const held = new Promise<void>((r) => (release = r));
      const arrived = new Promise<void>((r) => (reached = r));
      await w.boot({ throttle: NO_WAIT, step: async () => { reached(); await held; } });
      const signing = w.browser().signin(name, PASSWORD, { code: w.code(secret) });
      await arrived;
      // The holder removes the factor in another session: it needs the person row and the record row, which the sign-in holds.
      const removal = w.store.changeRecord(h, async (rec, tx) => {
        rec.totp = null;
        await tx.query("update page_sessions set revoked_at = $2 where revoked_at is null and person_id = (select id from persons where person_handle = $1)", [h, new Date()]);
      });
      await new Promise((r) => setTimeout(r, 50));
      release();
      await signing;
      expect((await removal).kind).toBe("ok");
      expect(await w.liveSessions(h), `repetition ${i}`).toBe(0);
    }
    await w.boot();
  });
});
