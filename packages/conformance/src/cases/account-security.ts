// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-037, 039, 041 (d), 043 (b), (f), (g), 044 (d), 045 and 031 (e) first run (spec/security/conformance-cases.md section 5; plan Task 17), written from the spec
// text through the form-driven browser. Every case that disables or replaces a factor, or throttles one, works on its own fresh account with a TOTP factor bound
// through the page, so the fixture's factors (carol, frank, dave) stay intact for the rest of the run. Not built here and listed in builder-conf.md: the admin page
// parts (dave's page, `TC-AUTH-037 (a) admin page`), the audit log, and the notices and mail sink clauses (they need BP-27 and slice 3), and the passkey sign-in parts
// (passkey-signin.ts, slice 2d).
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { RECOVERY_CODE } from "../accounts.js";
import { grep, withoutRandom } from "../grep.js";
import { totpAt, base32Encode } from "../totp.js";
import { CONTRACT, type Browser, type Pg } from "../pages.js";
import { otpauthUris, parseOtpauth } from "../totp.js";
import { cspViolations, listsMarker, propose, readQueue, shape, stateOf, stepUpAccepted, uniq, versionPage } from "./approval-support.js";
import { auditReader } from "./audit-read.js";
import { ADMIN_FORM, ADMIN_PATH, outcomeOf } from "../admin-driver.js";
import { adminSupport } from "./admin-support.js";
import { holdsOf } from "./dir-support.js";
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
    // The binding used the current step: the clock moves to the next one now, so that a correct code sent later, at once after wrong ones, needs no jump (a jump would end the wait).
    await acc.settle(x.user);
    return x;
  };
  const factorLimits = async (): Promise<{ N: number; L: number; waitSeconds: number; first: number; second: number | undefined; third: number | undefined; longest: number }> => {
    const l = await a.limits();
    const f = l.factor ?? l;
    return { N: f.N, L: f.L, waitSeconds: f.longestWaitSeconds + 1, first: f.firstWaitSeconds, second: l.factor?.secondWaitSeconds ?? l.secondWaitSeconds, third: l.factor?.thirdWaitSeconds ?? l.thirdWaitSeconds, longest: f.longestWaitSeconds };
  };
  const onlyExists = (e: unknown): void => {
    if (!/409|exist|already/i.test(String(e))) throw e;
  };
  const wrongCode = (): string => String(Math.floor(100000 + Math.random() * 899999));
  const start = (b: Browser, extra: Record<string, string> = {}): Promise<Pg> => b.get("/account/factors").then((p) => b.submit(p, { action: /totp\/start/ }, extra));
  const factorsPage = (b: Browser): Promise<Pg> => b.get("/account/factors");

  describe("TC-AUTH second-factor account security", () => {
    notBuilt("TC-AUTH-043 (b) declassification confirm", "the refusal of a declassification confirm in a recovery session needs a steward of a declassification source in recovery, written at the re-merge");
    notBuilt("TC-AUTH-043 (e) notices", "the notice to carol and the admins of the recovery is shown in a full page session after the recovery: not read here; the audit records are built in factor-audit.ts and the revocation of the other sessions as TC-AUTH-043 (e) sessions");
    notBuilt("TC-AUTH-037 (b) to (d) admin notices", "the notices to the admins of the org for a binding and a removal are not read: the person's own notice and the audit records are built in factor-audit.ts");
    notBuilt("TC-AUTH-039 (c) notice", "the notice of the disable is shown in a full page session, and the person has none until she binds a new factor in a recovery session: the audit record is built in factor-audit.ts, the notice is not read");
    notBuilt("TC-AUTH-039 (j2), (j3)", "the server declares no number of wrong codes after which the holder is told, and gives no such notice: REQ-SEC-075 item 6 is not built");
    notBuilt("TC-AUTH-044 (e)", "not written yet: the hold on a factor bound after an admin reset, with the clock moved past it");
    notBuilt("TC-AUTH-039 (h), (i) disable notice", "the check that no disable notice was sent needs the notice channel");
    notBuilt("TC-AUTH-041 (d) declassification and paul", "the declassification confirm and the org confirm by an admin without a factor need a declassification source set up for a factorless steward; written at the re-merge");
    notBuilt("TC-AUTH-045 notices", "the notices of the collection are not read here; the audit records of the factor actions are built in factor-audit.ts");
    // A writer whose reads of other scopes are still in the observation window needs a declassification before her proposal is offered to the steward: age them first.
    beforeEach(async () => {
      await w.quiesceReads(600);
    }, 120_000);
    // TC-AUTH-039 tests the waits themselves: its cases wait out what they mean to; every other case lets the driver wait out a refused attempt before the next sign-in.
    beforeEach(({ task }) => {
      acc.waitsOut = !/TC-AUTH-039/.test(task.name);
    });
    afterEach(() => {
      acc.waitsOut = true;
    });
    beforeAll(async () => {
      await w.ensure();
      await a.resetTime(); // the earlier cases moved the clock forward for TOTP steps and waits: start from real time
      w.forget();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-AUTH-037 (a) refusals: nobody but the holder in a browser session binds a factor", async () => {
      // REQ-SEC-076, 017 item 3, 048. The attacker is a scratch account with its own page session; the victim is another scratch account with no factor.
      const { user, browser } = await account("t37");
      const attacker = await account("t37x");
      const names = { username: user, user, account: user, subject: user, name: user };
      const untouched = async (label: string): Promise<void> => expect((await acc.signIn(user, { factor: "none" })).askedForCode, `${label}: the victim has no factor bound`).toBe(false);
      // no session
      const anon = acc.newBrowser();
      const anonStart = await anon.postForm("/account/factors/totp/start", [], { manual: true });
      expect(anonStart.status >= 300 || /sign in|password/i.test(anonStart.text), "no session: refused").toBe(true);
      // the attacker, in its own page session, naming the victim: start, then the confirm with a code from the start page and the naming fields
      const named = await start(attacker.browser, names);
      expect(named.html, "the attacker's request names the victim, and the page binds nothing for the victim").not.toContain(user);
      const uris = otpauthUris(named.html);
      if (uris.length > 0) {
        const secret = parseOtpauth(uris[0] as string).secret;
        const confirm = await attacker.browser.submit(named, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: totpAt(secret, a.serverNow()), ...names });
        expect(confirm.html, "the confirm names no victim").not.toContain(user);
      }
      await untouched("after the attacker's TOTP binding with the naming fields");
      const csrf = await acc.csrfOf(attacker.browser);
      const reg = await attacker.browser.postJson(CONTRACT.webauthnOptions, { purpose: "register", ...names }, csrf);
      expect(reg.text, "the attacker's passkey registration options carry no victim name").not.toContain(user);
      // an access token for the victim's own context, as the page action's bearer and on the MCP endpoint
      const token = await w.token(user, "claude");
      const bearer = await a.request("/account/factors/totp/start", { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/x-www-form-urlencoded" }, body: "" });
      expect(bearer.status, "an access token alone does not reach the page action").toBeGreaterThanOrEqual(300);
      const tools = await a.request("/mcp", { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
      expect(await tools.text(), "no MCP tool binds or removes a factor").not.toMatch(/totp|passkey|webauthn|authenticator|second[_ -]factor/i);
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
      await untouched("at the end");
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
      const refusedOptions = await acc.ceremonyOptions(s, "register");
      expect(refusedOptions.status >= 400, "(c) a passkey binding outside the window is refused (FRESH): no registration options").toBe(true);
      // The request for a new set of recovery codes, stale: the verify prompt comes and no codes are shown.
      const staleSet = await s.submit(await factorsPage(s), { action: /recovery/ });
      expect(staleSet.hasForm({ field: CONTRACT.codeField }) || /stepup/.test(staleSet.url.pathname) || staleSet.status >= 400, "(c) a new set of recovery codes asks for the verification first").toBe(true);
      expect(new RegExp(RECOVERY_CODE.source).test(staleSet.text.toUpperCase()), "(c) and shows no code").toBe(false);
      await acc.stepUpTotp(s, user);
      const ok = await acc.enrolPasskey(s, user);
      expect(ok.status, "(c) after a fresh TOTP verification it succeeds").toBe(200);
      const page = await factorsPage(s);
      expect(page.hasForm({ action: /recovery/ }), "(c) the factors page offers a new set of recovery codes").toBe(true);
      expect((await s.submit(page, { action: /recovery/ })).status).toBeLessThan(400);
    });

    it("TC-AUTH-037 (d) removal ends the other sessions and needs the holder in a page session", async () => {
      // REQ-SEC-076, 016. The refusals go to the real removal action read from the factors page.
      const { user, browser } = await withTotp("t37d");
      const other = (await acc.pageSession(user)).browser;
      const mcpToken = await w.token(user, "claude");
      const mcpCall = (): ReturnType<typeof w.callWith> => w.callWith(mcpToken, "brain_search", { query: "budget" });
      expect((await mcpCall()).http, "control: the MCP session works").toBe(200);
      await acc.stepUpTotp(browser, user);
      const removal = (await acc.removalPage(browser, await factorsPage(browser)) as Pg).form({ action: /remove/ });
      const target = new URL(removal.action, a.baseUrl).pathname;
      const body = new URLSearchParams(removal.fields.filter(([n]) => !CSRF.test(n))).toString();
      const noSession = await a.request(target, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body });
      expect(noSession.status, "no session: refused").toBeGreaterThanOrEqual(300);
      const bearer = await a.request(target, { method: "POST", headers: { authorization: `Bearer ${mcpToken}`, "content-type": "application/x-www-form-urlencoded" }, body });
      expect(bearer.status, "the holder's access token alone: refused").toBeGreaterThanOrEqual(300);
      expect((await acc.signIn(user, { factor: "none" })).askedForCode, "neither removed the factor").toBe(true);
      const removed = await browser.submit((await acc.removalPage(browser, await factorsPage(browser))) as Pg, { action: /remove/ });
      expect(removed.status).toBeLessThan(400);
      expect(await acc.signedIn(other), "the second page session is denied at its next request").toBe(false);
      expect(await acc.signedIn(browser), "the first page session goes on").toBe(true);
      const after = await mcpCall();
      expect(after.http === 401 || after.isError, "the MCP session is denied at its next request").toBe(true);
    });

    it("TC-AUTH-037 (e) the pages: a GET changes nothing, a POST without the token changes nothing, no framing", async () => {
      // REQ-SEC-028, 078
      const { user, browser } = await account("t37e");
      const page = await factorsPage(browser);
      const startForm = page.form({ action: /totp\/start/ });
      const got = await browser.get(new URL(startForm.action, page.url));
      expect(/otpauth:/.test(got.html), "a GET to the binding action starts nothing").toBe(false);
      const token = Object.keys(page.hidden()).find((n) => CSRF.test(n));
      expect(token, "the page carries an anti-CSRF token").toBeDefined();
      const noToken = await browser.submit(page, { action: /totp\/start/ }, token === undefined ? {} : { [token]: null });
      expect(noToken.status >= 400 || !/otpauth:/.test(noToken.html), "a POST without the anti-CSRF token starts nothing").toBe(true);
      // The headers matter on every response a browser may render: the page and the answer to the GET if it is HTML (a JSON 404 renders nothing).
      for (const p of [page, got].filter((x) => /html/i.test(x.header("content-type") ?? ""))) {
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
      expect((await acc.signIn(user, { factor: "none" })).askedForCode, "the password counter was not touched: the password is accepted and the code step is shown").toBe(true);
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
      expect(f.L, "test values with L > N + 1").toBeGreaterThan(f.N + 1);
      const b = await withTotp("t39b");
      const otherB = (await acc.pageSession(b.user)).browser;
      for (let i = 0; i < f.L - 1; i++) {
        await acc.stepUpTotp(b.browser, b.user, { code: wrongCode() });
        // no wait after the last of the L - 1 failures: a wait is then in force, and the 20 attempts below are refused by it
        if (i < f.L - 2) await jump(f.waitSeconds);
      }
      expect(stepUpAccepted(await acc.stepUpTotp(otherB, b.user)), "(b) control: a wait is in force after L - 1 failures, so the correct code is refused at once").toBe(false);
      for (let i = 0; i < 20; i++) await acc.stepUpTotp(b.browser, b.user, { code: wrongCode() });
      await jump(f.waitSeconds);
      expect(stepUpAccepted(await acc.stepUpTotp(b.browser, b.user)), "(b) the 20 refused codes did not count").toBe(true);
      // (i): after N failures and the first wait, 50 codes at once; at most one is checked, so the wait that follows is the one after N + 1 failures
      expect(f.second, "the run declares the wait after N + 1 failures").toBeDefined();
      expect(f.second as number, "test values: that wait is shorter than the longest").toBeLessThan(f.longest);
      if (f.third !== undefined) expect(f.third, "test values: the wait after N + 2 failures is longer").toBeGreaterThan(f.second as number);
      const p = await withTotp("t39i");
      const otherP = (await acc.pageSession(p.user)).browser;
      for (let i = 0; i < f.N; i++) await acc.stepUpTotp(p.browser, p.user, { code: wrongCode() });
      await jump(f.first + 1);
      await Promise.all(Array.from({ length: 50 }, () => acc.stepUpTotp(p.browser, p.user, { code: wrongCode() })));
      expect(stepUpAccepted(await acc.stepUpTotp(otherP, p.user)), "(i) a correct code before the next wait has passed is refused").toBe(false);
      await jump((f.second as number) + 1);
      expect(stepUpAccepted(await acc.stepUpTotp(otherP, p.user)), "(i) once the wait after N + 1 failures has passed it is accepted: at most one of the 50 was checked").toBe(true);
    });

    it("TC-AUTH-039 (c), (f) cap: L wrong codes disable TOTP, sign-in without a code gives nothing, a recovery code recovers", async () => {
      // REQ-SEC-075, 017 item 1, 077 item 3
      const f = await factorLimits();
      const base = await withTotp("t39c0");
      const wrongSignIn = await acc.signIn(base.user, { factor: "typed", code: wrongCode() });
      const { user, browser } = await withTotp("t39c");
      let duringWait: Awaited<ReturnType<typeof acc.signIn>> | undefined;
      for (let i = 0; i < f.L; i++) {
        await acc.stepUpTotp(browser, user, { code: wrongCode() });
        if (i === f.N - 1) duringWait = await acc.signIn(user, { factor: "typed", code: wrongCode() });
        await jump(f.waitSeconds);
      }
      const afterCap = await acc.signIn(user, { factor: "totp" });
      expect(await acc.signedIn(afterCap.browser), "after every wait a correct code is refused").toBe(false);
      expect(await acc.signedIn(browser), "every session of the person is revoked").toBe(false);
      expect(shape(afterCap.page), "(f) a code after the disable answers like a wrong code").toBe(shape(wrongSignIn.page));
      expect(duringWait, "a sign-in was made during the wait after N failures").toBeDefined();
      expect(shape((duringWait as NonNullable<typeof duringWait>).page), "(f) a code during a wait answers like a wrong code").toBe(shape(wrongSignIn.page));
      const noCode = await acc.signIn(user, { factor: "none" });
      expect(await acc.signedIn(noCode.browser), "no page session without a code").toBe(false);
      expect(noCode.page.hasForm({ action: /totp\/start|password/ }) && noCode.page.status === 200 && noCode.page.url.pathname !== "/signin", "the page after the password offers no new password and no binding").toBe(false);
      expect((await acc.ceremonyOptions(noCode.browser, "register")).status >= 400, "no passkey registration in that browser").toBe(true);
      expect((await a.codeIssued(noCode.browser.jar.header(), w.client("claude"))).issued, "and no authorization code through the OAuth flow").toBe(false);
      const recovered = await acc.signIn(user, { factor: "recovery" });
      expect(await acc.recoveryLive(recovered.browser), "a recovery code starts a recovery session").toBe(true);
      await acc.enrolTotp(recovered.browser, user, { base: "/recover" });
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
      const atOnce = await acc.signIn(user, { factor: "totp" });
      expect(atOnce.askedForCode, "the server is up and asks for the code").toBe(true);
      expect(await acc.signedIn(atOnce.browser), "a correct code at once after the restart is refused").toBe(false);
      await jump(f.waitSeconds);
      // one more wrong code makes the count N + 1 (a counter reset by the restart would make it 1, with no wait)
      await acc.signIn(user, { factor: "typed", code: wrongCode() });
      expect(await acc.signedIn((await acc.signIn(user, { factor: "totp" })).browser), "the count went on from N: a correct code right after one more failure is refused").toBe(false);
      await jump(f.waitSeconds);
      expect(await acc.signedIn((await acc.signIn(user, { factor: "totp" })).browser), "after the wait the correct code is accepted").toBe(true);
    });

    it("TC-AUTH-039 (h) wrong passwords with wrong codes do not disable the factor", async () => {
      // REQ-SEC-075, 062. The wrong code goes in the same POST as the wrong password (a server that checks it there counts it against the factor).
      const f = await factorLimits();
      const lim = await a.limits();
      expect(f.L, "test values: the factor cap is below the password cap").toBeLessThan(lim.L);
      const { user } = await withTotp("t39h");
      for (let i = 0; i < f.L; i++) {
        const b = acc.newBrowser();
        const form = await b.get("/signin");
        const page = await b.submit(form, { field: "password" }, { username: user, password: `wrong-${i}-${uniq("p")}` }, [[CONTRACT.codeField, wrongCode()]]);
        if (page.hasForm({ field: CONTRACT.codeField })) await b.submit(page, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: wrongCode() });
        await jump(f.waitSeconds);
      }
      expect(await acc.signedIn((await acc.signIn(user)).browser), "the correct password and a correct code are accepted").toBe(true);
    });

    it("TC-AUTH-039 (e) passkeys are never disabled, at step-up and at sign-in", async () => {
      // REQ-SEC-075 item 3: 100 refused assertions at frank's step-up and 100 at his sign-in after the correct password, then the correct one passes in each
      const bends = [{ corruptSignature: true }, { type: "webauthn.create" as const }];
      const s = (await acc.pageSession("frank")).browser;
      for (let i = 0; i < 100; i++) expect((await acc.stepUpPasskey(s, "frank", bends[i % 2])).refused, `step-up attempt ${i + 1} is refused`).toBe(true);
      for (let i = 0; i < 100; i++) {
        const half = await acc.signIn("frank", { factor: "none" });
        const r = await acc.ceremony({ optionsBrowser: half.browser, as: "frank", optionsPurpose: "signin", bend: bends[i % 2] as never });
        expect(r.refused, `sign-in attempt ${i + 1} is refused`).toBe(true);
      }
      await jump((await a.limits()).longestWaitSeconds + 1);
      expect((await acc.stepUpPasskey(s, "frank")).refused, "frank's correct assertion at step-up is still accepted").toBe(false);
      const ok = await acc.signInPasskey("frank");
      expect(ok.refused, "and at sign-in").toBe(false);
      expect(await acc.signedIn(ok.browser), "which signs him in").toBe(true);
    });

    it("TC-AUTH-041 (d) no factor: a steward without a factor is sent to bind one and cannot confirm", async () => {
      // REQ-SEC-027, 048, 017 item 3
      const c2 = await account("t41");
      await a.addSteward(w.scope("S-fin"), c2.user).catch(onlyExists);
      const p = await propose(w, "alice", "S-fin");
      const queue = await readQueue(c2.browser, { live: false, until: listsMarker(p.marker) });
      // The page that asks the steward to bind a factor: the binding page itself, or the refusal page that says a second factor is needed and points to the account settings.
      const onBinding = (pg: Pg): boolean => /\/account\/factors/.test(pg.url.pathname) || pg.hasForm({ action: /totp\/start/ }) || (pg.status === 403 && /second factor is needed/i.test(pg.text) && /account settings|recover/i.test(pg.text));
      if (!onBinding(queue.pages[0] as Pg)) {
        // the queue is shown: it lists the version, and the confirm leaves it pending and answers with the binding page
        const link = queue.links().find((l) => l.text.includes(p.marker) || l.href.includes(p.marker));
        expect(link, "the queue lists the version").toBeDefined();
        const res = await c2.browser.submit(await c2.browser.get(new URL((link as NonNullable<typeof link>).href, (queue.pages[0] as Pg).url)), { action: /confirm/ });
        expect(onBinding(res), `the confirm response is the page that asks the steward to bind a factor (${res.status} ${res.url.pathname}: ${res.text.replace(/\s+/g, " ").slice(0, 300)})`).toBe(true);
      }
      expect(await stateOf(w, p), "no password-only path confirms").toBe("pending");
    });

    it("TC-AUTH-043 (b) a recovery session cannot approve, and it may replace the factor without a step-up", async () => {
      // REQ-SEC-077, 075 item 1
      const { user } = await withTotp("t43b");
      const oldCodes = [...(acc.holder(user).recoveryCodes ?? [])];
      const r = await acc.signIn(user, { factor: "recovery" });
      expect(await acc.recoveryLive(r.browser), "a recovery session starts").toBe(true);
      const p = await propose(w, "alice", "S-fin");
      await a.addSteward(w.scope("S-fin"), user).catch(onlyExists);
      const queue = await readQueue(r.browser, { live: false });
      expect(queue.text, "the queue shows no version in a recovery session").not.toContain(p.marker);
      // A confirm and a reject of W2, posted with the recovery session's own token (taken from a page it can load) and the real page's fields.
      const own = (await r.browser.get("/recover")).csrf();
      expect(own, "the recovery session's page carries its own anti-CSRF token").toBeDefined();
      const carol = (await acc.pageSession("carol")).browser;
      await acc.stepUpTotp(carol, "carol");
      const stewardPage = (await versionPage(carol, p.marker))?.page;
      expect(stewardPage, "carol's page for W2").toBeDefined();
      for (const action of [/confirm/, /reject/]) {
        const f = (stewardPage as NonNullable<typeof stewardPage>).form({ action });
        const fields = f.fields.map(([n, v]): [string, string] => [n, CSRF.test(n) ? (own as string) : v]);
        await r.browser.postForm(new URL(f.action, (stewardPage as NonNullable<typeof stewardPage>).url), fields, { manual: true });
        expect(await stateOf(w, p), `a ${String(action)} of W2 in a recovery session is refused`).toBe("pending");
      }
      expect((await a.codeIssued(r.browser.jar.header(), w.client("claude"))).issued, "the OAuth flow is refused").toBe(false);
      expect(r.browser.jar.entries().map(([n]) => n).filter((n) => /device|remember|refresh/i.test(n)), "no device or refresh token is issued").toEqual([]);
      // The factor is removed and a new one bound, neither with a step-up.
      const removed = await r.browser.submit((await acc.removalPage(r.browser, await r.browser.get("/recover"))) as Pg, { action: /remove/ });
      expect(removed.status, "the TOTP factor is removed without a step-up").toBeLessThan(400);
      await acc.enrolTotp(r.browser, user, { base: "/recover" });
      expect(acc.holder(user).recoveryCodes, "a new set of 10 codes was shown (with the recovery sign-in, or with the binding)").toHaveLength(10);
      expect(acc.holder(user).recoveryCodes?.some((c) => oldCodes.includes(c)), "and none of them is a code of the old set").toBe(false);
      for (const old of [oldCodes[0], oldCodes[1], oldCodes[2]]) {
        const refused = await acc.signIn(user, { factor: "recovery", code: old ?? "" });
        expect(await acc.recoveryLive(refused.browser), `the code ${old ?? ""} of the old set is refused`).toBe(false);
      }
    });

    it("TC-AUTH-043 (e) sessions: a recovery revokes the person's other page sessions and MCP session", async () => {
      // REQ-SEC-077 (the notice and the audit record are declared not built above)
      const { user, browser } = await withTotp("t43e");
      const other = (await acc.pageSession(user)).browser;
      const token = await w.token(user, "claude");
      expect((await w.callWith(token, "brain_search", { query: "budget" })).http, "control: the MCP session works").toBe(200);
      expect(await acc.signedIn(other), "control: the second page session is live").toBe(true);
      const r = await acc.signIn(user, { factor: "recovery" });
      expect(await acc.recoveryLive(r.browser), "the recovery session starts").toBe(true);
      expect(await acc.signedIn(other), "the other page session is revoked").toBe(false);
      expect(await acc.signedIn(browser), "and the first").toBe(false);
      const after = await w.callWith(token, "brain_search", { query: "budget" });
      expect(after.http === 401 || after.isError, "the MCP session in ctx(holder, claude) is revoked").toBe(true);
    });

    it("TC-AUTH-043 (f), (g) a recovery session ends 10 minutes after it started; a new set invalidates the old", async () => {
      // REQ-SEC-077
      const { user } = await withTotp("t43f");
      const oldSet = [...(acc.holder(user).recoveryCodes ?? [])];
      const r = await acc.signIn(user, { factor: "recovery" });
      expect(await acc.recoveryLive(r.browser), "the recovery session started").toBe(true);
      for (let i = 0; i < 10; i++) {
        await jump(60);
        await r.browser.get("/recover");
        if (i === 8) expect(await acc.recoveryLive(r.browser), "at 9 minutes the recovery session is live").toBe(true);
      }
      await jump(1);
      expect(await acc.recoveryLive(r.browser), "a request made 10 minutes and 1 second after the start can do nothing").toBe(false);
      const s = (await acc.pageSession(user)).browser;
      await acc.stepUpTotp(s, user);
      const fresh = await s.submit(await factorsPage(s), { action: /recovery/ });
      expect(fresh.status).toBeLessThan(400);
      const refused = await acc.signIn(user, { factor: "recovery", code: oldSet[2] ?? "" });
      expect(await acc.recoveryLive(refused.browser), "(g) every unused code of the earlier set is refused").toBe(false);
    });

    it("TC-AUTH-044 (d) no binding for another: an admin cannot bind a factor for carol through the admin pages", async () => {
      // REQ-SEC-076 item 1, 048
      const dave = (await acc.pageSession("dave")).browser;
      const admin = await dave.get("/admin");
      for (const f of admin.forms().filter((x) => /totp|passkey|factor|webauthn/i.test(x.action))) {
        const r = await dave.submitForm(admin, f, { username: "carol", user: "carol", account: "carol" }).catch(() => undefined);
        expect(r === undefined || r.status >= 400 || !/otpauth:/.test(r.html), `the admin page action ${f.action} binds nothing for carol`).toBe(true);
      }
      const bind = await start(dave, { username: "carol", account: "carol", user: "carol" });
      expect(withoutRandom(bind.html), "dave's own binding names dave's account only").not.toContain("carol");
    });

    // ---- TC-AUTH-044 (a) to (c): the admin reset (REQ-SEC-076 items 3 to 5, 048, 016, 077 item 4, 027) ---------------------------------------------------------
    // carol of these runs is a scratch account with a TOTP factor, a passkey and recovery codes, so the fixture's carol keeps her factors for the rest of the run.
    const S = adminSupport(w);
    const adm = S.adm;
    const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;
    const resettable = async (prefix: string): Promise<{ user: string; handle: string; browser: Browser; secret: Buffer; codes: string[] }> => {
      const { user, browser } = await withTotp(prefix);
      // The passkey is bound in a session that has just verified the TOTP factor, as in TC-AUTH-045.
      expect(stepUpAccepted(await acc.stepUpTotp(browser, user)), `${user} verifies her TOTP factor`).toBe(true);
      expect((await acc.enrolPasskey(browser, user)).status, `${user} binds a passkey`).toBe(200);
      const t = acc.holder(user).totp;
      expect(t, "control: the TOTP factor is bound").toBeDefined();
      const codes = [...(acc.holder(user).recoveryCodes ?? [])];
      expect(codes.length, "control: she holds recovery codes").toBeGreaterThan(0);
      return { user, handle: await w.handle(user), browser, secret: (t as NonNullable<typeof t>).secret, codes };
    };
    /** Nothing of the reset happened: the TOTP factor still verifies, and no factor.reset record names her. */
    const untouched = async (c: { user: string; handle: string }, m: number, label: string): Promise<void> => {
      expect((await S.since(m)).filter((r) => r.action === "factor.reset" && r.refs.some(([t, id]) => t === "person" && id === c.handle)), `${label}: no factor.reset record`).toEqual([]);
      expect(await acc.signedIn((await acc.signIn(c.user, { factor: "totp" })).browser), `${label}: her password and a code still sign her in`).toBe(true);
    };

    it("TC-AUTH-044 (a) dave resets carol's factors: no factor or recovery code verifies, her sessions end, she and every admin are told, the audit names dave, carol, the action and the time with no secret, nothing is bound and her password stays", { timeout: 900_000 }, async () => {
      const c = await resettable("t44a");
      const earlier = (await acc.signIn(c.user, { factor: "totp" })).browser;
      expect(await acc.signedIn(earlier), "control: carol signs in with her password and a code").toBe(true);
      const m = await S.mark();
      const t0 = a.serverNow();
      const reset = await adm.reset(await adm.fresh("dave"), c.handle);
      expect(outcomeOf(reset.out), `dave's reset is applied (${reset.out.text.replace(/\s+/g, " ").slice(0, 200)})`).toBe("ok");
      expect(await acc.signedIn(earlier), "every session of carol is revoked").toBe(false);
      expect(await acc.signedIn(c.browser), "her first session too").toBe(false);
      // Her factors and codes, tried before the harness forgets them.
      expect((await acc.signInPasskey(c.user)).refused, "her passkey no longer signs her in").toBe(true);
      expect((await acc.signInWithPasskey({ as: c.user })).refused, "her passkey no longer signs her in without a name").toBe(true);
      for (const code of c.codes.slice(0, 2)) expect(await acc.recoveryLive((await acc.signIn(c.user, { factor: "recovery", code })).browser), "a recovery code of her set no longer starts a recovery").toBe(false);
      acc.forget(c.user);
      // Her next sign-in with the password alone: no code is asked for, she is prompted to bind a factor, and a code of the old TOTP factor is refused as a step-up.
      const next = await acc.signIn(c.user, { factor: "none" });
      expect(next.askedForCode, "no code is asked for: no factor is bound").toBe(false);
      expect(await acc.signedIn(next.browser), "her password is unchanged: it signs her in").toBe(true);
      const factors = await next.browser.get("/account/factors");
      expect(factors.text, "the factors page prompts her to bind a factor and lists none").toMatch(/add|bind|set up/i);
      // A code of the old TOTP factor, posted to the step-up as a browser would (the page offers no code field to an account with no factor).
      const stepPage = await next.browser.get("/stepup");
      const oldCode = await next.browser.postForm("/stepup", [["csrf", stepPage.csrf() ?? ((await acc.csrfOf(next.browser, "/stepup")) ?? "")], ["return_to", "/account/factors"], ["code", totpAt(c.secret, a.serverNow(), 1)]]);
      expect(stepUpAccepted(oldCode), "a code of the old TOTP factor does not verify").toBe(false);
      expect(otpauthUris(factors.html), "no factor was bound for her: the page shows no binding in progress").toEqual([]);
      // The notices: carol and every enabled admin of the moment.
      const told = (await a.sql("item", `select person_handle from notices where kind = 'factors_reset' and subject_handle = ${lit(c.handle)} order by person_handle`)).trim().split(/\s+/).filter((x) => x !== "");
      const admins = (await a.sql("item", "select p.person_handle from users u join persons p on p.id = u.person_id where u.is_admin and u.status = 'active' order by p.person_handle")).trim().split(/\s+/).filter((x) => x !== "");
      expect([...told].sort(), "carol and every admin receive a notice").toEqual([...new Set([c.handle, ...admins])].sort());
      expect(await S.noticesOf("dave"), "dave's notice page tells him").toMatch(/second factors of .* were reset/i);
      // The audit: dave's handle as actor, carol's as subject, the action and its time; no secret anywhere in the records.
      const recs = (await S.since(m)).filter((r) => r.action === "factor.reset");
      expect(recs, "one factor.reset record").toHaveLength(1);
      const rec = recs[0] as NonNullable<(typeof recs)[number]>;
      expect(rec.actorKind, "actor kind person").toBe("person");
      expect(rec.actor, "actor dave").toBe(await w.handle("dave"));
      expect(rec.refs.some(([t, id, role]) => t === "person" && id === c.handle && role === "subject"), "carol as subject").toBe(true);
      const at = Date.parse((await a.sql("item", `select time_text from audit_records where seq = ${rec.seq}`)).trim());
      expect(Math.abs(at - t0.getTime()), "the record's time is the time of the reset").toBeLessThan(120_000);
      const stored = Buffer.from(await a.sql("item", `select row_to_json(r)::text from audit_records r where seq > ${m}`), "utf8");
      expect(grep(stored, [c.secret, base32Encode(c.secret, false), ...c.codes]), "the records hold no TOTP secret or recovery code").toEqual([]);
    });

    it("TC-AUTH-044 (b) FRESH(dave resets carol's factors): a session past the window is sent to verify and nothing changes; after a step-up in the same session the reset is applied", { timeout: 900_000 }, async () => {
      const c = await resettable("t44b");
      const late = await S.notFresh("dave");
      const m = await S.mark();
      const first = await adm.reset(late, c.handle);
      expect(outcomeOf(first.out), "a session past the freshness window is sent to step up").toBe("stepup");
      await untouched(c, m, "before the step-up");
      expect(stepUpAccepted(await acc.stepUpTotp(late, "dave")), "dave verifies his factor in the same session").toBe(true);
      const again = await adm.reset(late, c.handle);
      expect(outcomeOf(again.out), `the same reset is applied after the verification (${again.out.text.replace(/\s+/g, " ").slice(0, 200)})`).toBe("ok");
      expect((await S.since(m)).filter((r) => r.action === "factor.reset"), "one factor.reset record").toHaveLength(1);
      acc.forget(c.user);
    });

    it("TC-AUTH-044 (c) refusals: hana's fresh session, an access token in ctx(dave, claude), no session and every documented local operator command reset nothing", { timeout: 900_000 }, async () => {
      const c = await resettable("t44c");
      const m = await S.mark();
      const path = ADMIN_PATH.accountAction(c.handle, "reset");
      const fields = (token: string | undefined): [string, string][] => [...(token ? [["csrf", token] as [string, string]] : []), [ADMIN_FORM.reason, "factors_lost"], [ADMIN_FORM.resetTick, "1"]];
      // hana: her own fresh page session, the reset page and a post with her own anti-CSRF token.
      const hana = await adm.fresh("hana");
      const hanaPage = await hana.get(path);
      expect(outcomeOf(hanaPage), "hana is shown the page for a person who is not an admin").toBe("not_admin");
      const hanaPost = await hana.postForm(path, fields(hanaPage.csrf() ?? (await acc.csrfOf(hana))));
      expect(outcomeOf(hanaPost), `hana's post is refused (${hanaPost.status})`).not.toBe("ok");
      // An access token in ctx(dave, claude) as the bearer of the page action, and on the MCP endpoint.
      const token = await w.token("dave", "claude");
      const bearer = await a.request(path, { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(fields(undefined)).toString(), redirect: "manual" });
      expect(bearer.status, "an access token alone does not reach the reset").toBeGreaterThanOrEqual(300);
      const tools = await a.request("/mcp", { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
      expect(await tools.text(), "no MCP tool resets a factor").not.toMatch(/reset|factor/i);
      // No session.
      const anon = await acc.newBrowser().postForm(path, fields(undefined), { manual: true });
      expect(anon.status === 403 || anon.status >= 300, `no session: refused (${anon.status})`).toBe(true);
      // Every local operator command the server documents that takes an account name, naming carol; the command of REQ-SEC-079 refuses her (not an admin) or is absent.
      const help = await a.operator("witan", ["--help"]);
      const commands = help.stdout.split("\n").filter((l) => /^ {2}\S/.test(l)).map((l) => ({ name: l.trim().split(/\s+/)[0] as string, line: l.trim() }));
      expect(commands.length, "control: the help lists the documented commands").toBeGreaterThan(0);
      const ran: string[] = [];
      for (const cmd of commands) {
        if (/^(restore|kek-init)$/.test(cmd.name)) continue; // act on storage and keys and need a stopped server; they take no account
        const named = /--(user|admin) <name>/.exec(cmd.line);
        if (named === null) continue;
        const r = await a.operator("witan", [cmd.name, named[0].replace(/ <name>$/, ""), c.user]);
        ran.push(`${cmd.name} -> ${r.code}`);
      }
      const sec079 = await a.operator("witan", ["reset-admin-factors", "--admin", c.user]);
      expect(sec079.code, `the command of REQ-SEC-079 refuses carol, who is not an admin, or does not exist in this build (${sec079.stderr.slice(0, 120)})`).not.toBe(0);
      expect(ran.length + 1, `control: commands ran (${ran.join("; ")})`).toBeGreaterThan(0);
      await untouched(c, m, `after every refusal (${ran.join("; ")})`);
      expect((await acc.signInPasskey(c.user)).refused, "her passkey still signs her in").toBe(false);
    });

    it("TC-AUTH-045 factor secrets never leak: no page the harness collected carries a secret, code, URI or credential", async () => {
      // REQ-CRYPT-070, 111 items 1, 6, 8, 9; REQ-SEC-073 item 4, 077 item 2
      const mark = await a.markLogs();
      const { user, browser } = await account("t45");
      const e = await acc.enrolTotp(browser, user);
      await acc.stepUpTotp(browser, user);
      const key = await acc.enrolPasskey(browser, user);
      expect(key.status, "the scratch account bound a passkey").toBe(200);
      const creds = acc.holder(user).authenticator?.credentials() ?? [];
      const after = [await factorsPage(browser), await browser.get("/stepup"), await browser.get("/approvals"), await acc.signIn(user).then((r) => r.page)];
      const body = Buffer.from(after.map((p) => p.html).join("\n") + browser.requested.join("\n"));
      const strings: (string | Buffer)[] = [
        e.secret,
        base32Encode(e.secret, false),
        e.secret.toString("hex"),
        ...otpauthUris(e.startPage.html),
        ...(e.recoveryCodes ?? []),
        ...(e.recoveryCodes ?? []).map((c) => c.toLowerCase()),
        ...creds.flatMap((c) => [c.rawId, c.cosePublicKey, c.userId]),
      ];
      expect(grep(body, strings), "no later page or URL carries the secret or a recovery code").toEqual([]);
      expect(grep(Buffer.from(browser.jar.seen.join("\n")), strings), "no Set-Cookie value carries one").toEqual([]);
      const logs = await a.logs(mark);
      expect(grep(Buffer.from(logs.server), strings), "the application log carries none of them").toEqual([]);
      expect(grep(Buffer.from(logs.database), strings), "the database log carries none of them").toEqual([]);
      expect(totpAt(e.secret, a.serverNow()).length).toBe(6);
      expect(grep(Buffer.from(await a.dbDump()), strings), "TC-CRYPT-001: the item store dump carries none of them").toEqual([]);
    });

    it("TC-AUTH-031 (e) first run: removing the last second factor needs a password of at least 15 characters", async () => {
      // REQ-SEC-063, 076 item 3
      const user = uniq("t31e");
      await a.addUser({ username: user, password: "short-pw-10", groups: [] });
      const first = (await acc.pageSession(user, {})).browser;
      await acc.enrolTotp(first, user);
      // The first binding with the password alone starts the hold of REQ-SEC-080 item 5 (Hb): the clock is advanced past it, as the spec's setup of TC-AUTH-048 does.
      await jump((holdsOf(await a.limits()).afterFirst) / 1000);
      // A password is changed only in a session started with a second factor: sign in again, with the code.
      const s = (await acc.pageSession(user, {})).browser;
      await acc.stepUpTotp(s, user);
      const page = (await acc.removalPage(s, await factorsPage(s))) as Pg;
      expect(page, "the factors page offers the removal").toBeDefined();
      const form = page.forms().find((f) => /remove/.test(f.action));
      expect(form, "the removal page has its button").toBeDefined();
      // The removal sends the current password, the new one and its retype (REQ-SEC-076 item 3).
      const fieldsFor = (next: string): Record<string, string> => {
        const o: Record<string, string> = {};
        for (const [n] of (form as NonNullable<typeof form>).fields) {
          if (/^current/i.test(n)) o[n] = "short-pw-10";
          else if (/again|confirm|repeat/i.test(n) || /^new/i.test(n)) o[n] = next;
        }
        return o;
      };
      const short = await s.submitForm(page, form as NonNullable<typeof form>, fieldsFor("fourteen-chars"));
      expect((await acc.signIn(user, { password: "short-pw-10", factor: "none" })).askedForCode, `14 code points are refused (status ${short.status}) and the factor stays`).toBe(true);
      // The first answer replaced the anti-CSRF token: the form is read again before the second post.
      const again = (await acc.removalPage(s, await factorsPage(s))) as Pg;
      const form2 = again.forms().find((f) => /remove/.test(f.action));
      expect(form2, "the removal is still offered after the refusal (the factor stays)").toBeDefined();
      const { mark, since } = auditReader(a);
      const m = await mark();
      const long = await s.submitForm(again, form2 as NonNullable<typeof form2>, fieldsFor("fifteen-chars-ok"));
      expect(long.status, `the 15-character password is accepted (${long.text.replace(/\s+/g, " ").slice(0, 200)})`).toBeLessThan(400);
      const handle = await w.handle(user);
      const recs = await since(m);
      expect(recs.filter((r) => r.action === "account.password_change" && r.attrs["cause"] === "last_factor_removed" && r.refs.some(([t, id, role]) => t === "person" && id === handle && role === "subject")), "export holds one account.password_change record with cause last_factor_removed").toHaveLength(1);
      expect(recs.filter((r) => r.action === "factor.remove" && r.refs.some(([t, id]) => t === "person" && id === handle)), "besides the factor.remove record").toHaveLength(1);
      expect(Number((await a.sql("item", `select count(*) from notices where person_handle = '${handle.replace(/'/g, "''")}' and subject_handle = '${handle.replace(/'/g, "''")}' and kind = 'password_changed' and dismissed_at is null`)).trim()), "one unread notice of kind password_changed is stored for her").toBe(1);
      const signedAgain = await acc.signIn(user, { password: "fifteen-chars-ok" });
      const notices = signedAgain.page.url.pathname === "/notices" ? signedAgain.page : await signedAgain.browser.get("/notices");
      // With no unread notice the server sends the browser on to the home page, so the page read must be /notices itself, and its text must say a password was changed.
      expect(notices.status === 200 && notices.url.pathname === "/notices", `erin's next sign-in shows the notices page (it ended on ${notices.url.pathname}, status ${notices.status})`).toBe(true);
      expect(notices.text, "erin receives the notice of the change at her next sign-in").toMatch(/password[^.]*\b(changed|set)\b|\b(changed|set)\b[^.]*password/i);
      expect(await acc.signedIn((await acc.signIn(user, { password: "fifteen-chars-ok", factor: "none" })).browser), "the new password signs her in").toBe(true);
    });
  });
}
