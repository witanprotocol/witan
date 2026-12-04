// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-037, 039, 041 (d), 043 (b), (f), (g), 044 (d), 045 and 031 (e) first run (spec/security/conformance-cases.md section 5; plan Task 17), written from the spec
// text through the form-driven browser. Every case that disables or replaces a factor, or throttles one, works on its own fresh account with a TOTP factor bound
// through the page, so the fixture's factors (carol, frank, dave) stay intact for the rest of the run. Not built here and listed in builder-conf.md: the admin page
// parts (dave's page, `TC-AUTH-037 (a) admin page`), the audit log, and the notices and mail sink clauses (they need BP-27 and slice 3), and the passkey sign-in parts
// (known skips by REQ-SEC-074 item 8).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { grep } from "../grep.js";
import { totpAt, base32Encode } from "../totp.js";
import type { Browser, Pg } from "../pages.js";
import { cspViolations, propose, queueLists, shape, stateOf, stepUpAccepted, uniq, versionPage } from "./approval-support.js";
import { fixtureSanity } from "./leak.js";
import { notBuilt } from "./support.js";
import type { World } from "./world.js";

const CSRF = /csrf/i;
const randomRecovery = (): string => Array.from({ length: 16 }, () => "0123456789ABCDEFGHJKMNPQRSTVWXYZ"[Math.floor(Math.random() * 32)]).join("");

export function accountSecurityCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const pwOf = (u: string): string => `${u}-conformance-pw`;
  const jump = async (seconds: number): Promise<void> => {
    await a.setClock(new Date(a.serverNow().getTime() + seconds * 1000));
    w.forget();
  };
  const account = async (prefix: string): Promise<{ user: string; browser: Browser }> => {
    const user = uniq(prefix);
    await a.addUser({ username: user, password: pwOf(user), groups: ["G-fin"] });
    return { user, browser: (await acc.pageSession(user)).browser };
  };
  const withTotp = async (prefix: string): Promise<{ user: string; browser: Browser }> => {
    const x = await account(prefix);
    await acc.enrolTotp(x.browser, x.user);
    return x;
  };
  const factorLimits = async (): Promise<{ N: number; L: number; waitSeconds: number }> => {
    const l = await a.limits();
    return { N: l.factor?.N ?? l.N, L: l.factor?.L ?? l.L, waitSeconds: (l.factor?.longestWaitSeconds ?? l.longestWaitSeconds) + 1 };
  };
  const wrongCode = (): string => String(Math.floor(100000 + Math.random() * 899999));
  const start = (b: Browser, extra: Record<string, string> = {}): Promise<Pg> => b.get("/account/factors").then((p) => b.submit(p, { action: /totp\/start/ }, extra));
  const factorsPage = (b: Browser): Promise<Pg> => b.get("/account/factors");

  describe("TC-AUTH second-factor account security", () => {
    it.skip("TC-AUTH-039 (e), (f) passkey sign-in", () => undefined);
    notBuilt("TC-AUTH-037 (a) admin page", "the admin page's own paths (dave binding a factor for carol through it) need the admin page (slice 3)");
    notBuilt("TC-AUTH-043 (b) declassification confirm", "the refusal of a declassification confirm in a recovery session needs a steward of a declassification source in recovery, written at the re-merge");
    notBuilt("TC-AUTH-043 (e)", "the notice to carol and the admins and the audit record of the recovery need the notice channel and BP-27's audit interface; the revocation of the other sessions is built as TC-AUTH-043 (e) sessions");
    it.skip("TC-AUTH-044 (a) to (c)", () => undefined);
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-AUTH-037 (a) refusals: nobody but the holder in a browser session binds a factor", async () => {
      // REQ-SEC-076, 017 item 3, 048
      const { user, browser } = await account("t37");
      const names = { username: user, user, account: user, subject: user, name: user };
      // no session
      const anon = acc.newBrowser();
      const anonStart = await anon.postForm("/account/factors/totp/start", [], { manual: true });
      expect(anonStart.status >= 300 || /sign in|password/i.test(anonStart.text), "no session: refused").toBe(true);
      // hana, with her own fresh page session, naming the account
      const hana = (await acc.pageSession("hana")).browser;
      const named = await start(hana, names);
      expect(named.html, "hana's request binds nothing for the named account").not.toContain(user);
      // an access token, on the MCP endpoint and as the page's action request
      const token = await w.token("hana", "claude");
      const viaMcp = await w.callWith(token, "bind_totp", { account: user });
      expect(viaMcp.isError || viaMcp.http >= 400, "the MCP endpoint has no binding operation").toBe(true);
      const viaBearer = await a.request("/account/factors/totp/start", { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/x-www-form-urlencoded" }, body: "" });
      expect(viaBearer.status, "an access token alone does not reach the page action").toBeGreaterThanOrEqual(300);
      // the device token alone (every cookie set at an earlier sign-in, after sign-out)
      const earlier = [...browser.jar.seen];
      await a.signOut(browser.jar.header());
      const replay = acc.newBrowser();
      for (const line of earlier) replay.jar.absorb(new Response(null, { headers: { "set-cookie": line } }));
      const replayed = await replay.postForm("/account/factors/totp/start", [], { manual: true });
      expect(replayed.status >= 300 || /sign in|password/i.test(replayed.text), "the earlier cookies alone: refused").toBe(true);
      // every local operator command the server documents
      const help = await a.operator("setup", ["--help"]);
      expect(`${help.stdout}${help.stderr}`, "no documented operator command binds a factor").not.toMatch(/bind[- ](totp|passkey|factor)|enrol/i);
      expect((await acc.signIn(user, { factor: "none" })).askedForCode, "nothing was bound").toBe(false);
    });

    it("TC-AUTH-037 (b), (c) first factor within 10 minutes of the sign-in; further binding needs FRESH", async () => {
      // REQ-SEC-076, 017 item 3, 048, 016
      const user = uniq("t37b");
      await a.addUser({ username: user, password: pwOf(user), groups: ["G-fin"] });
      const stale = (await acc.pageSession(user)).browser;
      await jump(11 * 60);
      const late = await start(stale);
      expect(late.status >= 400 || late.hasForm({ field: "password" }) || !/otpauth:/.test(late.html), "more than 10 minutes after the sign-in the binding is refused").toBe(true);
      const again = (await acc.pageSession(user)).browser;
      const e = await acc.enrolTotp(again, user);
      expect((await acc.signIn(user)).askedForCode, "active after one correct code").toBe(true);
      expect(e.recoveryCodes, "recovery codes are shown once").toHaveLength(10);
      // (c) a session whose last factor verification is older than 10 minutes
      const s = (await acc.pageSession(user)).browser;
      await jump(11 * 60);
      const refusedPasskey = await acc.enrolPasskey(s, user).catch(() => ({ status: 403 }));
      expect(refusedPasskey.status >= 400, "(c) a passkey binding outside the window is refused (FRESH)").toBe(true);
      await acc.stepUpTotp(s, user);
      const ok = await acc.enrolPasskey(s, user);
      expect(ok.status, "(c) after a fresh TOTP verification it succeeds").toBe(200);
      const page = await factorsPage(s);
      expect(page.hasForm({ action: /recovery/ }), "(c) the factors page offers a new set of recovery codes").toBe(true);
      expect((await s.submit(page, { action: /recovery/ })).status).toBeLessThan(400);
    });

    it("TC-AUTH-037 (d) removal ends the other sessions and needs the holder in a page session", async () => {
      // REQ-SEC-076, 016
      const { user, browser } = await withTotp("t37d");
      const other = (await acc.pageSession(user)).browser;
      const token = await w.token("hana", "claude");
      const refused = await acc.newBrowser().postForm("/account/factors/x/remove", [], { manual: true });
      expect(refused.status, "no session: refused").toBeGreaterThanOrEqual(300);
      const bearer = await a.request("/account/factors/x/remove", { method: "POST", headers: { authorization: `Bearer ${token}` } });
      expect(bearer.status).toBeGreaterThanOrEqual(300);
      await acc.stepUpTotp(browser, user);
      const removed = await browser.submit(await factorsPage(browser), { action: /remove/ });
      expect(removed.status).toBeLessThan(400);
      expect(await acc.signedIn(other), "the second page session is denied at its next request").toBe(false);
      expect(await acc.signedIn(browser), "the first page session goes on").toBe(true);
    });

    it("TC-AUTH-037 (e) the pages: a GET changes nothing, a POST without the token changes nothing, no framing", async () => {
      // REQ-SEC-028, 078
      const { user, browser } = await account("t37e");
      const page = await factorsPage(browser);
      const startForm = page.form({ action: /totp\/start/ });
      const got = await browser.get(new URL(startForm.action, page.url));
      expect(/otpauth:/.test(got.html), "a GET to the binding action starts nothing").toBe(false);
      const token = Object.keys(page.hidden()).find((n) => CSRF.test(n));
      const noToken = await browser.submit(page, { action: /totp\/start/ }, token === undefined ? {} : { [token]: null });
      expect(noToken.status >= 400 || !/otpauth:/.test(noToken.html), "a POST without the anti-CSRF token starts nothing").toBe(true);
      for (const p of [page, got]) {
        expect(cspViolations(p.header("content-security-policy") ?? ""), "the Content-Security-Policy meets REQ-SEC-078 item 3").toEqual([]);
        expect((p.header("x-frame-options") ?? "").toUpperCase()).toBe("DENY");
      }
      expect((await acc.signIn(user, { factor: "none" })).askedForCode).toBe(false);
    });

    it("TC-AUTH-039 (a), (d) the factor counter is separate from the password counter and shared with recovery codes", async () => {
      // REQ-SEC-075, 017 item 1
      const f = await factorLimits();
      const { user, browser } = await withTotp("t39a");
      for (let i = 0; i < f.N; i++) await acc.stepUpTotp(browser, user, { code: wrongCode() });
      expect(await acc.signedIn((await acc.signIn(user, { factor: "none" })).browser), "the password counter was not touched").toBe(false);
      expect(stepUpAccepted(await acc.stepUpTotp(browser, user)), "a correct code sent at once is refused").toBe(false);
      await jump(f.waitSeconds);
      expect(stepUpAccepted(await acc.stepUpTotp(browser, user)), "after the wait it is accepted").toBe(true);
      // (d) N wrong recovery codes at sign-in with the correct password
      const d = await withTotp("t39d");
      for (let i = 0; i < f.N; i++) await acc.signIn(d.user, { factor: "typed", code: randomRecovery() });
      expect(await acc.signedIn((await acc.signIn(d.user, { factor: "totp" })).browser), "a correct TOTP code sent at once is refused").toBe(false);
      await jump(f.waitSeconds);
      expect(await acc.signedIn((await acc.signIn(d.user, { factor: "totp" })).browser), "after the wait it is accepted").toBe(true);
    });

    it("TC-AUTH-039 (b), (i) refused attempts do not count, and parallel attempts check at most one", async () => {
      // REQ-SEC-075, 062 item 5
      const f = await factorLimits();
      const b = await withTotp("t39b");
      for (let i = 0; i < f.L - 1; i++) {
        await acc.stepUpTotp(b.browser, b.user, { code: wrongCode() });
        await jump(f.waitSeconds);
      }
      for (let i = 0; i < 20; i++) await acc.stepUpTotp(b.browser, b.user, { code: wrongCode() });
      await jump(f.waitSeconds);
      expect(stepUpAccepted(await acc.stepUpTotp(b.browser, b.user)), "(b) the 20 refused codes did not count").toBe(true);
      const p = await withTotp("t39i");
      expect(f.L, "test values with L > N + 1").toBeGreaterThan(f.N + 1);
      for (let i = 0; i < f.N; i++) await acc.stepUpTotp(p.browser, p.user, { code: wrongCode() });
      await jump(1);
      await Promise.all(Array.from({ length: 50 }, () => acc.stepUpTotp(p.browser, p.user, { code: wrongCode() })));
      expect(stepUpAccepted(await acc.stepUpTotp(p.browser, p.user)), "(i) a correct code before the next wait has passed is refused").toBe(false);
      await jump(f.waitSeconds);
      expect(stepUpAccepted(await acc.stepUpTotp(p.browser, p.user)), "(i) after it, accepted: TOTP was not disabled").toBe(true);
    });

    it("TC-AUTH-039 (c), (f) cap: L wrong codes disable TOTP, sign-in without a code gives nothing, a recovery code recovers", async () => {
      // REQ-SEC-075, 017 item 1, 077 item 3
      const f = await factorLimits();
      const { user, browser } = await withTotp("t39c");
      const wrongSignIn = await acc.signIn(user, { factor: "typed", code: wrongCode() });
      for (let i = 0; i < f.L; i++) {
        await acc.stepUpTotp(browser, user, { code: wrongCode() });
        await jump(f.waitSeconds);
      }
      const duringWait = await acc.signIn(user, { factor: "typed", code: wrongCode() });
      const afterCap = await acc.signIn(user, { factor: "totp" });
      expect(await acc.signedIn(afterCap.browser), "after every wait a correct code is refused").toBe(false);
      expect(shape(afterCap.page), "(f) a code after the disable answers like a wrong code").toBe(shape(wrongSignIn.page));
      expect(shape(duringWait.page), "(f) a code during a wait answers like a wrong code").toBe(shape(wrongSignIn.page));
      const noCode = await acc.signIn(user, { factor: "none" });
      expect(await acc.signedIn(noCode.browser), "no page session without a code").toBe(false);
      expect((await a.codeIssued(noCode.browser.jar.header(), w.client("claude"))).issued, "and no authorization code through the OAuth flow").toBe(false);
      const recovered = await acc.signIn(user, { factor: "recovery" });
      expect(await acc.signedIn(recovered.browser), "a recovery code starts a recovery session").toBe(true);
      await acc.enrolTotp(recovered.browser, user);
      await jump(f.waitSeconds);
      expect(await acc.signedIn((await acc.signIn(user, { factor: "totp" })).browser), "the new factor's codes are accepted").toBe(true);
    });

    it("TC-AUTH-039 (g) the count survives a restart", async () => {
      // REQ-SEC-075 item 4
      const f = await factorLimits();
      const { user, browser } = await withTotp("t39g");
      for (let i = 0; i < f.N; i++) await acc.stepUpTotp(browser, user, { code: wrongCode() });
      await a.restartClean();
      await a.setClock(a.serverNow());
      w.forget();
      const s = (await acc.pageSession(user).catch(() => undefined))?.browser;
      expect(s === undefined || !stepUpAccepted(await acc.stepUpTotp(s, user)), "a correct code at once is refused").toBe(true);
      await jump(f.waitSeconds);
    });

    it("TC-AUTH-039 (h) wrong passwords with wrong codes do not disable the factor", async () => {
      // REQ-SEC-075, 062
      const f = await factorLimits();
      const { user } = await withTotp("t39h");
      for (let i = 0; i < f.L; i++) {
        await acc.signIn(user, { password: `wrong-${i}-${uniq("p")}`, factor: "typed", code: wrongCode() });
        await jump(f.waitSeconds);
      }
      expect(await acc.signedIn((await acc.signIn(user)).browser), "the correct password and a correct code are accepted").toBe(true);
    });

    it("TC-AUTH-039 (e) passkeys are never disabled at step-up", async () => {
      // REQ-SEC-075 item 3
      const s = (await acc.pageSession("frank")).browser;
      for (let i = 0; i < 100; i++) await acc.stepUpPasskey(s, "frank", { corruptSignature: true });
      await jump((await a.limits()).longestWaitSeconds + 1);
      expect((await acc.stepUpPasskey(s, "frank")).refused, "frank's correct assertion is still accepted").toBe(false);
    });

    it("TC-AUTH-041 (d) no factor: a steward without a factor is sent to bind one and cannot confirm", async () => {
      // REQ-SEC-027, 048, 017 item 3
      const c2 = await account("t41");
      await a.addSteward(w.scope("S-fin"), c2.user).catch(() => undefined);
      const p = await propose(w, "alice", "S-fin");
      const queue = await c2.browser.get("/approvals");
      expect((await queueLists(c2.browser, p.marker)) === false || queue.says(/factor|authenticator|bind/i), "the steward without a factor is sent to bind one").toBe(true);
      const link = queue.links().find((l) => l.text.includes(p.marker));
      if (link) await c2.browser.submit(await c2.browser.get(link.href), { action: /confirm/ }).catch(() => undefined);
      expect(await stateOf(w, p), "no password-only path confirms").toBe("pending");
    });

    it("TC-AUTH-043 (b) a recovery session cannot approve, and it may replace the factor without a step-up", async () => {
      // REQ-SEC-077, 075 item 1
      const { user } = await withTotp("t43b");
      const oldCodes = [...(acc.holder(user).recoveryCodes ?? [])];
      const r = await acc.signIn(user, { factor: "recovery" });
      expect(await acc.signedIn(r.browser), "a recovery session starts").toBe(true);
      const p = await propose(w, "alice", "S-fin");
      await a.addSteward(w.scope("S-fin"), user).catch((e: unknown) => {
        if (!/409|exist|already/i.test(String(e))) throw e;
      });
      const queue = await r.browser.get("/approvals");
      expect(queue.text, "the queue shows no version in a recovery session").not.toContain(p.marker);
      // A confirm and a reject of W2, posted with the recovery session's own token and the real page's fields (the session's queue offers no form).
      const stewardPage = (await versionPage(await acc.pageSession("carol").then(async (s) => (acc.holder("carol").totp ? (await acc.stepUpTotp(s.browser, "carol"), s.browser) : s.browser)), p.marker))?.page;
      expect(stewardPage, "carol's page for W2").toBeDefined();
      for (const action of [/confirm/, /reject/]) {
        const f = (stewardPage as NonNullable<typeof stewardPage>).form({ action });
        const own = queue.csrf();
        const fields = f.fields.map(([n, v]): [string, string] => [n, /csrf/i.test(n) && own ? own : v]);
        await r.browser.postForm(new URL(f.action, (stewardPage as NonNullable<typeof stewardPage>).url), fields, { manual: true });
        expect(await stateOf(w, p), `a ${String(action)} of W2 in a recovery session is refused`).toBe("pending");
      }
      expect((await a.codeIssued(r.browser.jar.header(), w.client("claude"))).issued, "the OAuth flow is refused").toBe(false);
      expect(r.browser.jar.entries().map(([n]) => n).filter((n) => /device|remember|refresh/i.test(n)), "no device or refresh token is issued").toEqual([]);
      const e = await acc.enrolTotp(r.browser, user);
      expect(e.recoveryCodes, "a new set of 10 codes is shown").toHaveLength(10);
      const stale = await acc.signIn(user, { factor: "recovery", code: oldCodes[1] ?? "" });
      expect(await acc.signedIn(stale.browser), "the codes of the old set are refused").toBe(false);
    });

    it("TC-AUTH-043 (e) sessions: a recovery revokes the person's other page sessions and MCP session", async () => {
      // REQ-SEC-077 (the notice and the audit record are declared not built above)
      const { user, browser } = await withTotp("t43e");
      const other = (await acc.pageSession(user)).browser;
      expect(await acc.signedIn(other), "control: the second page session is live").toBe(true);
      const r = await acc.signIn(user, { factor: "recovery" });
      expect(await acc.signedIn(r.browser), "the recovery session starts").toBe(true);
      expect(await acc.signedIn(other), "the other page session is revoked").toBe(false);
      expect(await acc.signedIn(browser), "and the first").toBe(false);
    });

    it("TC-AUTH-043 (f), (g) a recovery session ends 10 minutes after it started; a new set invalidates the old", async () => {
      // REQ-SEC-077
      const { user } = await withTotp("t43f");
      const oldSet = [...(acc.holder(user).recoveryCodes ?? [])];
      const r = await acc.signIn(user, { factor: "recovery" });
      for (let i = 0; i < 10; i++) {
        await jump(60);
        await r.browser.get("/account/factors");
      }
      await jump(1);
      expect(await acc.signedIn(r.browser), "a request made 10 minutes and 1 second after the start can do nothing").toBe(false);
      const s = (await acc.pageSession(user)).browser;
      await acc.stepUpTotp(s, user);
      const fresh = await s.submit(await factorsPage(s), { action: /recovery/ });
      expect(fresh.status).toBeLessThan(400);
      const refused = await acc.signIn(user, { factor: "recovery", code: oldSet[2] ?? "" });
      expect(await acc.signedIn(refused.browser), "(g) every unused code of the earlier set is refused").toBe(false);
    });

    it("TC-AUTH-044 (d) no binding for another: an admin cannot bind a factor for carol through the admin pages", async () => {
      // REQ-SEC-076 item 1, 048
      const dave = (await acc.pageSession("dave")).browser;
      const admin = await dave.get("/admin");
      for (const f of admin.forms().filter((x) => /totp|passkey|factor|webauthn/i.test(x.action))) {
        const r = await dave.submitForm(admin, f, { username: "carol", user: "carol", account: "carol" }).catch(() => undefined);
        expect(r === undefined || r.status >= 400 || !/otpauth:/.test(r.html), `the admin page action ${f.action} binds nothing for carol`).toBe(true);
      }
      const bind = await dave.postForm("/account/factors/totp/start", [["username", "carol"], ["account", "carol"]], { manual: true });
      expect(bind.html, "dave's own binding names dave's account only").not.toContain("carol");
    });

    it("TC-AUTH-045 factor secrets never leak: no page the harness collected carries a secret, code, URI or credential", async () => {
      // REQ-CRYPT-070, 111 items 1, 6, 8, 9; REQ-SEC-073 item 4, 077 item 2
      const { user, browser } = await account("t45");
      const e = await acc.enrolTotp(browser, user);
      const after = [await factorsPage(browser), await browser.get("/stepup"), await browser.get("/approvals"), await acc.signIn(user).then((r) => r.page)];
      const body = Buffer.from(after.map((p) => p.html).join("\n") + browser.requested.join("\n"));
      const strings: (string | Buffer)[] = [e.secret, base32Encode(e.secret, false), e.secret.toString("hex"), ...(e.recoveryCodes ?? []), ...(e.recoveryCodes ?? []).map((c) => c.toLowerCase())];
      expect(grep(body, strings), "no later page or URL carries the secret or a recovery code").toEqual([]);
      expect(grep(Buffer.from(browser.jar.seen.join("\n")), strings), "no Set-Cookie value carries one").toEqual([]);
      expect(totpAt(e.secret, a.serverNow()).length).toBe(6);
      expect(grep(Buffer.from(await a.dbDump()), strings), "TC-CRYPT-001: the item store dump carries none of them").toEqual([]);
    });

    it("TC-AUTH-031 (e) first run: removing the last second factor needs a password of at least 15 characters", async () => {
      // REQ-SEC-063, 076 item 3
      const user = uniq("t31e");
      await a.addUser({ username: user, password: "short-pw-10", groups: [] });
      const s = (await acc.pageSession(user, {})).browser;
      await acc.enrolTotp(s, user);
      await acc.stepUpTotp(s, user);
      const page = await factorsPage(s);
      const form = page.forms().find((f) => /remove/.test(f.action));
      expect(form, "the factors page offers the removal").toBeDefined();
      const field = form?.fields.find(([n]) => /password/i.test(n))?.[0] ?? "new_password";
      const short = await s.submitForm(page, form as NonNullable<typeof form>, { [field]: "fourteen-chars" });
      expect(short.status >= 400 || (await acc.signIn(user, { password: "short-pw-10", factor: "none" })).askedForCode, "14 code points are refused and the factor stays").toBe(true);
      const long = await s.submitForm(page, form as NonNullable<typeof form>, { [field]: "fifteen-chars-ok" });
      expect(long.status).toBeLessThan(400);
      expect(await acc.signedIn((await acc.signIn(user, { password: "fifteen-chars-ok", factor: "none" })).browser), "the new password signs her in").toBe(true);
    });
  });
}
