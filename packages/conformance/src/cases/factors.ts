// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-038 to 043 (spec/security/conformance-cases.md section 5, "Second factors"; slice 2b, plan Task 17): TOTP time steps and replay, the secret
// from the server only and shown once, the pending enrolment, one TOTP factor, the freshness window, a factor at every sign-in, recovery codes and
// the passkey ceremony checks. Written from the spec text, not from the server. The factors are bound through the real pages (World.bindFactors);
// no seam binds, reads or seeds one. Cases that need a person without a factor use a fresh account, so erin stays the password-only control.
// The audit log and the notices are not read here (they need the audit interface of BP-27): those clauses are listed in builder-conf.md.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { grep } from "../grep.js";
import { loadedResources } from "../forms.js";
import { parseOtpauth, base32Encode, stepOf, totpAt } from "../totp.js";
import { CONTRACT, type Browser, type Pg } from "../pages.js";
import { differ, expectConfirmSucceeds, expectFreshHolds, queueLists, shape, stepUpAccepted, uniq } from "./approval-support.js";
import { fixtureSanity } from "./leak.js";
import type { World } from "./world.js";

const pwOf = (u: string): string => `${u}-conformance-pw`;
const START = /totp\/start/;
const CONFIRM = /totp\/confirm/;

export function factorCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const now = (): Date => a.serverNow();
  const jump = async (seconds: number): Promise<void> => {
    await a.setClock(new Date(now().getTime() + seconds * 1000));
    w.forget();
  };
  /** Moves the clock until at least `n` steps lie after every step the harness has used for the person. */
  const pastSteps = async (user: string, n: number): Promise<void> => {
    const last = acc.holder(user).totp?.lastStep ?? stepOf(now());
    const target = Math.max(stepOf(now()), last) + n;
    if (target > stepOf(now())) await jump((target - stepOf(now())) * 30);
  };
  /** A fresh account in G-fin, signed in, and optionally with TOTP bound through the page. */
  const fresh = async (prefix: string, withTotp: boolean): Promise<{ user: string; browser: Browser }> => {
    const user = uniq(prefix);
    await a.addUser({ username: user, password: pwOf(user), groups: ["G-fin"] });
    const s = await acc.pageSession(user);
    if (withTotp) await acc.enrolTotp(s.browser, user);
    return { user, browser: s.browser };
  };
  const client = (): ReturnType<typeof w.client> => w.client("claude");
  /** The public origin the authenticator signs for (REQ-SEC-074 item 1), and the same origin on another port. */
  const pub = new URL(acc.origin);
  const pubPort = Number(pub.port || (pub.protocol === "https:" ? 443 : 80));
  const otherPort = `${pub.protocol}//${pub.hostname}:${pubPort + 1}`;
  /** Moves the clock to 2 seconds past a step boundary, so a boundary cannot fall between computing a code and the server checking it (CN1). */
  const align = async (): Promise<void> => {
    const sec = (now().getTime() / 1000) % 30;
    await jump((32 - sec) % 30 || 30);
  };
  /** Two page sessions made stale (more than 10 minutes since the sign-in), for the FRESH checks. */
  const stale = async (user: string): Promise<Browser> => {
    const s = await acc.pageSession(user);
    await jump(11 * 60);
    return s.browser;
  };
  const pendingUri = (p: Pg): ReturnType<typeof parseOtpauth> => parseOtpauth(p.html.match(/otpauth:\/\/totp\/[^\s"'<>]+/)?.[0]?.replace(/&amp;/g, "&") ?? "");

  describe("TC-AUTH second factors", () => {
    it.skip("TC-AUTH-040 passkey sign-in without a password", () => undefined);
    it.skip("TC-AUTH-042 (d) passkey sign-in without a password", () => undefined);
    beforeAll(async () => {
      await w.ensure();
      await a.resetTime(); // the earlier cases moved the clock forward for TOTP steps and waits: start from real time
      w.forget();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    /** frank (or another) after the correct password, before any second factor: the browser holds the half-finished sign-in. */
    const afterPassword = async (user: string): Promise<Browser> => {
      const r = await acc.signIn(user, { factor: "none" });
      expect(r.askedForCode, `${user}: the password step asks for a second factor`).toBe(true);
      return r.browser;
    };
    /**
     * The OAuth flow as a person starts it: the browser requests /authorize with no session and follows the redirects to the sign-in page, the sign-in (and the code
     * step, if the server shows one) is submitted on the pages it leads to, and the consent page is approved if one comes. The run reports whether the final redirect
     * to the client's redirect URI carries a code, and with `exchange` the token endpoint's status for it (REQ-SEC-017 items 1 and 2).
     */
    const oauthSignIn = async (user: string, o: { password?: string; factor?: "totp" | "recovery" | "none" | "typed"; code?: string; browser?: Browser; exchange?: boolean }): Promise<{ issued: boolean; tokenStatus?: number; page: Pg }> => {
      await acc.settle(user); // a wait the server holds against the person (an earlier wrong password or code) is waited out before the flow starts
      const b = o.browser ?? acc.newBrowser();
      const cl = client();
      const { path, verifier } = a.authorizeUrl(cl);
      const stop = { stopAt: cl.redirectUri };
      let page = await b.get(path, stop);
      expect(page.hasForm({ field: "password" }), "/authorize with no session leads to the sign-in page").toBe(true);
      page = await b.submit(page, { field: "password" }, { username: user, password: o.password ?? pwOf(user) }, [], stop);
      const factor = o.factor ?? (acc.holder(user).totp ? "totp" : "none");
      if (page.hasForm({ field: CONTRACT.codeField }) && factor !== "none") {
        const code = factor === "typed" ? (o.code ?? "") : factor === "recovery" ? (o.code ?? acc.nextRecoveryCode(user)) : (o.code ?? (await acc.code(user)));
        page = await b.submit(page, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: code }, [], stop);
      }
      // Notices not yet read (a factor bound or removed by an earlier case) are shown once after the sign-in; the person reads them and goes on (REQ-SEC-076).
      for (let i = 0; i < 3 && page.status === 200 && page.url.pathname === "/notices"; i++) {
        const next = page.links().find((l) => /continue/i.test(l.text));
        if (!next) break;
        page = await b.get(new URL(next.href, page.url), stop);
      }
      const consent = page.forms().find((f) => f.fields.some(([n]) => n === "decision") || /authorize/.test(f.action));
      if (consent && page.status === 200 && /decision|authorize/i.test(page.html) && !page.hasForm({ field: CONTRACT.codeField })) {
        page = await b.postForm(new URL(consent.action || "/authorize", page.url), [...consent.fields.filter(([n]) => n !== "decision"), ["decision", "approve"]], stop);
      }
      const loc = page.trail.at(-1)?.location ?? null;
      let code: string | null = null;
      try {
        if (loc && loc.startsWith(cl.redirectUri)) code = new URL(loc).searchParams.get("code");
      } catch {
        code = null;
      }
      if (!code) return { issued: false, page };
      if (!o.exchange) return { issued: true, page };
      const tok = await a.tokenRequest({ grant_type: "authorization_code", code, redirect_uri: cl.redirectUri, client_id: cl.clientId, code_verifier: verifier });
      return { issued: true, tokenStatus: tok.status, page };
    };

    it("TC-AUTH-038 (a) time steps: t-1, t and t+1 are accepted, t-2 and t+2 are refused", async () => {
      // REQ-SEC-073
      for (const k of [-2, -1, 0, 1, 2]) {
        const s = await acc.pageSession("carol").catch(async (e: unknown) => {
          const g = await a.sql("item", "select kind, factor_failures, factor_wait_until, totp_disabled, totp_last_step, pw_failures, pw_wait_until, updated_at, now() from account_guard order by updated_at desc limit 4");
          throw new Error(`${String(e)} // account_guard: ${g.replace(/\n/g, " ; ")} // limits ${JSON.stringify(await a.limits())}`);
        });
        await pastSteps("carol", 3);
        await align();
        const pg = await acc.stepUpTotp(s.browser, "carol", { code: await acc.code("carol", { k, reuse: true }) });
        acc.noteStepUsed("carol", stepOf(now()) + k);
        expect(stepUpAccepted(pg), `k = ${k}`).toBe(Math.abs(k) <= 1);
      }
    });

    it("TC-AUTH-038 (b) replay: a code is accepted once, an older one never, two at once at most once", async () => {
      // REQ-SEC-073. The first part assumes N >= 3 wrong codes before a wait (the run's declared limits).
      const s1 = await acc.pageSession("carol");
      const s2 = await acc.pageSession("carol");
      await pastSteps("carol", 3);
      await align();
      const t = await acc.code("carol", { reuse: true });
      acc.noteStepUsed("carol", stepOf(now()));
      expect(stepUpAccepted(await acc.stepUpTotp(s1.browser, "carol", { code: t })), "the code of step t").toBe(true);
      expect(stepUpAccepted(await acc.stepUpTotp(s2.browser, "carol", { code: t })), "the same code in a second page session").toBe(false);
      expect(stepUpAccepted(await acc.stepUpTotp(s2.browser, "carol", { code: await acc.code("carol", { k: -1, reuse: true }) })), "the code of t-1, never accepted before").toBe(false);
      await jump(30);
      const t1 = await acc.code("carol");
      expect(stepUpAccepted(await acc.stepUpTotp(s2.browser, "carol", { code: t1 })), "the code of t+1").toBe(true);
      // Two page sessions made stale, both step-up pages loaded, the same code posted at the same moment: at most one session becomes fresh (CI4).
      const b1 = await stale("carol");
      const b2 = await stale("carol");
      await align();
      const next = await acc.code("carol");
      const pages = await Promise.all([b1.get("/stepup"), b2.get("/stepup")]);
      const posted = await Promise.all([b1.submit(pages[0] as Pg, { field: "code" }, { code: next }), b2.submit(pages[1] as Pg, { field: "code" }, { code: next })]);
      expect(posted.filter(stepUpAccepted).length, "two page sessions present the same code at the same moment: at most one passes").toBeLessThanOrEqual(1);
      const results = await Promise.all([confirmAttemptState(b1), confirmAttemptState(b2)]);
      expect(results.filter((x) => x === "published").length, "and at most one session is fresh").toBeLessThanOrEqual(1);
    });

    /** The state of a throwaway confirm for carol in the given session (after the posts of a race). */
    const confirmAttemptState = async (b: Browser): Promise<string> => (await (await import("./approval-support.js")).confirmAttempt(w, b, "carol")).state;

    it("TC-AUTH-038 (c) the secret comes from the server only", async () => {
      // REQ-SEC-073 item 4
      const { user, browser } = await fresh("tt", false);
      const mine = Buffer.from("harness-chosen-secret-20");
      const mine32 = base32Encode(mine, false);
      const names = ["secret", "totp_secret", "seed", "key", "otp_secret", "shared_secret", "base32", "uri", "otpauth", "totp"];
      const secretFields = Object.fromEntries(names.map((n) => [n, mine32]));
      const start = await browser.submit(await browser.get("/account/factors"), { action: START }, secretFields);
      expect(start.html, "the server ignored the secret the harness sent").not.toContain(mine32);
      if (start.hasForm({ action: CONFIRM })) await browser.submit(start, { action: CONFIRM }, { code: totpAt(mine, now()), ...secretFields });
      expect((await acc.signIn(user)).askedForCode, "no code computed from the harness's secret binds a factor").toBe(false);
    });

    it("TC-AUTH-038 (d) shown once, with the defaults and no leak", async () => {
      // REQ-SEC-073 item 4, REQ-CRYPT-111 item 1
      const user = uniq("td");
      await a.addUser({ username: user, password: pwOf(user), groups: ["G-fin"] });
      const handle = await w.handle(user);
      const b = acc.newBrowser();
      expect(await acc.signedIn((await acc.signIn(user, { browser: b })).browser)).toBe(true);
      const e = await acc.enrolTotp(b, user);
      expect(e.uri.algorithm === undefined || e.uri.algorithm.toUpperCase() === "SHA1", "SHA1 or the default").toBe(true);
      expect(e.uri.digits === undefined || e.uri.digits === 6).toBe(true);
      expect(e.uri.period === undefined || e.uri.period === 30).toBe(true);
      expect(e.secret.length * 8, "a secret of at least 160 bits").toBeGreaterThanOrEqual(160);
      expect(e.uri.issuer, "the label carries the issuer").toBeTruthy();
      expect(e.uri.account, "and the account name").toBe(user);
      expect(e.uri.label, "and not the person handle").not.toContain(handle);
      expect(e.uri.label, "nor the org ID").not.toContain(w.scope("org"));
      expect(e.startPage.header("cache-control")).toContain("no-store");
      expect(e.startPage.header("referrer-policy")).toBe("no-referrer");
      for (const r of loadedResources(e.startPage.html)) expect(new URL(r, pub).origin, `the enrolment page loads ${r} from its own origin only`).toBe(pub.origin);
      const spaced = e.startPage.text.match(/(?:[A-Z2-7]{4}[\s-]){3,}[A-Z2-7]{1,4}/)?.[0];
      const needles: (string | Buffer)[] = [e.secret, ...(spaced ? [spaced] : [])];
      expect(grep(Buffer.from(b.requested.join("\n")), needles), "no URL the browser requested carried the secret").toEqual([]);
      const later = [e.confirmPage, await b.get("/account/factors"), await b.get("/stepup")];
      const text = later.map((p) => p.html + " " + p.text.replace(/[\s-]/g, "")).join("\n");
      expect(grep(Buffer.from(text), needles), "after the confirmation no page carries the secret, as shown or ungrouped").toEqual([]);
      // Within the time step of the confirmation, a step-up or a sign-in with the code that confirmed the binding is refused (REQ-SEC-073 item 2); at the next step, that step's code is accepted.
      const confirming = await acc.code(user, { reuse: true });
      expect(stepUpAccepted(await acc.stepUpTotp(b, user, { code: confirming })), "a step-up with the code that confirmed the binding is refused").toBe(false);
      expect(await acc.signedIn((await acc.signIn(user, { factor: "typed", code: confirming })).browser), "and so is a sign-in with it").toBe(false);
      await acc.settle(user, { steps: true });
      expect(stepUpAccepted(await acc.stepUpTotp(b, user)), "at the next time step that step's code is accepted").toBe(true);
    });

    it("TC-AUTH-038 (e) a pending enrolment verifies nothing, and expires", async () => {
      // REQ-SEC-073
      const { user, browser } = await fresh("tp", false);
      const start = await browser.submit(await browser.get("/account/factors"), { action: START });
      const secret = pendingUri(start).secret;
      const stepped = await browser.get("/stepup").then((p) => browser.submit(p, { field: "code" }, { code: totpAt(secret, now()) }), () => undefined);
      expect(stepped === undefined || !stepUpAccepted(stepped), "a code from the pending secret does not pass a step-up").toBe(true);
      expect((await acc.signIn(user)).askedForCode, "nor does it make sign-in ask for a code").toBe(false);
      await jump((await a.limits()).pendingTotpSeconds + 60);
      const late = await browser.submit(start, { action: CONFIRM }, { code: totpAt(secret, now()) });
      expect(late.status >= 400 || late.hasForm({ field: "code" }) || late.says(/expired|start again|no longer/i), "an expired pending secret is refused").toBe(true);
      expect((await acc.signIn(user)).askedForCode, "and no TOTP factor is active").toBe(false);
    });

    it("TC-AUTH-038 (e) with an active factor and a pending one, the pending secret's code passes neither step-up nor sign-in", async () => {
      // REQ-SEC-073 (CI5): the step-up page has a code form, so the check is reached
      const { user, browser } = await fresh("tpa", true);
      await acc.stepUpTotp(browser, user);
      const start = await browser.submit(await browser.get("/account/factors"), { action: START });
      const pending = pendingUri(start).secret;
      const s = await stale(user);
      await pastSteps(user, 3);
      const page = await s.get("/stepup");
      expect(page.hasForm({ field: "code" }), "the step-up page asks for a code").toBe(true);
      const r = await s.submit(page, { field: "code" }, { code: totpAt(pending, now()) });
      expect(stepUpAccepted(r), "a code of the pending secret is refused at step-up").toBe(false);
      const signed = await acc.signIn(user, { factor: "typed", code: totpAt(pending, now()) });
      expect(await acc.signedIn(signed.browser), "and at sign-in").toBe(false);
    });

    it("TC-AUTH-038 (f) one TOTP factor: a second binding replaces the first", async () => {
      // REQ-SEC-073
      const { user, browser } = await fresh("tf", true);
      const first = acc.holder(user).totp?.secret as Buffer;
      await acc.stepUpTotp(browser, user);
      const second = await acc.enrolTotp(browser, user);
      expect(second.secret.equals(first)).toBe(false);
      await pastSteps(user, 3);
      const s = await acc.pageSession(user);
      await pastSteps(user, 3);
      const old = await acc.stepUpTotp(s.browser, user, { code: totpAt(first, now()) });
      expect(stepUpAccepted(old), "codes from the first secret are refused from then on").toBe(false);
      const s2 = await acc.pageSession(user);
      expect(stepUpAccepted(await acc.stepUpTotp(s2.browser, user)), "control: a code of the second secret is accepted in the same session").toBe(true);
    });

    it("TC-AUTH-041 (a) only a TOTP code or a passkey assertion starts the window", async () => {
      // REQ-SEC-027, 048, 077 item 4
      await expectFreshHolds(w, await stale("carol"), "carol", "stale", { thenStepUp: true });
      const viaRecovery = await stale("carol");
      await acc.stepUpTotp(viaRecovery, "carol", { code: acc.nextRecoveryCode("carol") });
      await expectFreshHolds(w, viaRecovery, "carol", "after a recovery code");
      // The device token: carol's live page session made stale, plus every cookie set at an earlier sign-in in another browser, kept after sign-out.
      const earlierSession = await acc.pageSession("carol");
      const earlier = [...earlierSession.browser.jar.seen];
      await a.signOut(earlierSession.browser.jar.header());
      const live = await stale("carol");
      // Replay only the cookies the live session does not already have: a signed-out session cookie must not overwrite the live one.
      const have = new Set(live.jar.names());
      for (const line of earlier) if (!have.has((line.split("=")[0] as string).trim())) live.jar.absorb(new Response(null, { headers: { "set-cookie": line } }));
      await live.get("/stepup");
      await live.get("/approvals");
      await expectFreshHolds(w, live, "carol", "with her earlier device token cookies");
      // Re-entering her password where the page accepts one never starts the window.
      const pw = await stale("carol");
      const stepPage = await pw.get("/stepup");
      if (stepPage.hasForm({ field: "password" })) {
        await pw.submit(stepPage, { field: "password" }, { password: pwOf("carol") });
      } else {
        // The page offers no password field: send the password anyway, as an extra field of the code form (a server must not start the window on it).
        const f = stepPage.forms().find((x) => x.fields.some(([n]) => /code/i.test(n)) || /stepup/.test(x.action));
        if (f) await pw.postForm(new URL(f.action, stepPage.url), [...f.fields.filter(([n]) => !/code|password/i.test(n)), ["password", pwOf("carol")]], { manual: true });
      }
      await expectFreshHolds(w, pw, "carol", "after her password at step-up");
      const ok = await stale("carol");
      await acc.stepUpTotp(ok, "carol");
      await expectConfirmSucceeds(w, ok, "carol", "a TOTP code makes the same confirm succeed");
      const frank = await stale("frank");
      await expectFreshHolds(w, frank, "frank", "frank stale");
      expect((await acc.stepUpPasskey(frank, "frank")).refused, "frank's passkey assertion is accepted").toBe(false);
      await expectConfirmSucceeds(w, frank, "frank", "after frank's passkey assertion");
    });

    it("TC-AUTH-041 (b) the window is absolute: 10 minutes and 1 second ends it", async () => {
      // REQ-SEC-027
      const s = await acc.pageSession("carol");
      await jump(60);
      await acc.stepUpTotp(s.browser, "carol");
      await jump(9 * 60);
      await s.browser.get("/approvals");
      await expectConfirmSucceeds(w, s.browser, "carol", "control: at about 9 minutes the confirm still succeeds");
      for (let i = 0; i < 60; i++) {
        await jump(1);
        if (i % 20 === 0) await s.browser.get("/approvals");
      }
      await jump(2);
      await expectFreshHolds(w, s.browser, "carol", "10 minutes and 1 second after the step-up", { thenStepUp: true });
    });

    it("TC-AUTH-041 (c) one session: a step-up in browser B1 does not make browser B2 fresh", async () => {
      // REQ-SEC-027 item 3
      const b1 = await acc.pageSession("carol");
      const b2 = await acc.pageSession("carol");
      await jump(11 * 60);
      await acc.stepUpTotp(b1.browser, "carol");
      await expectFreshHolds(w, b2.browser, "carol", "B2");
      await expectConfirmSucceeds(w, b1.browser, "carol", "control: B1");
    });

    it("TC-AUTH-042 (a) the OAuth flow asks for the code and issues no code without it", async () => {
      // REQ-SEC-017 items 1 and 2
      const none = await oauthSignIn("carol", { factor: "none" });
      expect(none.page.hasForm({ field: CONTRACT.codeField }), "the sign-in reached through /authorize asks for the code").toBe(true);
      expect(none.issued, "no authorization code with the password only").toBe(false);
      const wrongCode = await oauthSignIn("carol", { factor: "typed", code: "000000" });
      expect(wrongCode.issued, "nor with a wrong code").toBe(false);
      const wrongPw = await acc.signIn("carol", { password: "not-her-password-0000", factor: "none" });
      const wrongCodeSignIn = await acc.signIn("carol", { factor: "typed", code: "000000" });
      expect(shape(wrongCodeSignIn.page), `the wrong code answers like a wrong password (${differ(shape(wrongCodeSignIn.page), shape(wrongPw.page))})`).toBe(shape(wrongPw.page));
      const wrongPwOauth = await oauthSignIn("carol", { password: "not-her-password-0000", factor: "none" });
      expect(wrongPwOauth.issued, "a wrong password through the flow issues no code").toBe(false);
      const ok = await oauthSignIn("carol", { exchange: true });
      expect(ok.issued, `a correct code issues an authorization code (the last page: ${ok.page.status} ${ok.page.url.pathname}, trail ${JSON.stringify(ok.page.trail.map((t) => [t.status, t.location]))}, text: ${ok.page.text.slice(0, 300)})`).toBe(true);
      expect(ok.tokenStatus, "which the token endpoint exchanges").toBe(200);
    });

    it("TC-AUTH-042 (b) a device token never replaces the code", async () => {
      // REQ-SEC-017 item 1
      const first = await acc.pageSession("carol");
      const earlier = [...first.browser.jar.seen];
      await a.signOut(first.browser.jar.header());
      const b = acc.newBrowser();
      for (const line of earlier) b.jar.absorb(new Response(null, { headers: { "set-cookie": line } }));
      const r = await acc.signIn("carol", { browser: b, factor: "none" });
      expect(r.askedForCode, "the code is asked").toBe(true);
      expect(await acc.signedIn(r.browser), "and no session exists without it").toBe(false);
      expect((await a.codeIssued(r.browser.jar.header(), client())).issued, "and no authorization code is issued").toBe(false);
    });

    it("TC-AUTH-042 (c) an earlier password-only session does not reach /authorize once a factor is bound", async () => {
      // REQ-SEC-017 item 1
      const user = uniq("te");
      await a.addUser({ username: user, password: pwOf(user), groups: ["G-fin"] });
      const b1 = (await acc.signIn(user)).browser;
      const b2 = (await acc.signIn(user)).browser;
      await acc.enrolTotp(b2, user);
      expect((await a.codeIssued(b1.jar.header(), client())).issued, "no authorization code before the code is asked").toBe(false);
    });

    it("TC-AUTH-042 (d) frank signs in with his password and a passkey assertion in place of the code; erin without a factor signs in with her password", async () => {
      // REQ-SEC-017, 074
      const ok = await acc.signInPasskey("frank");
      expect(ok.refused, "control: a correct assertion after the correct password").toBe(false);
      expect(await acc.signedIn(ok.browser), "signs frank in").toBe(true);
      const bad = await acc.signInPasskey("frank", { uv: false });
      expect(bad.refused || !(await acc.signedIn(bad.browser)), "the same with the user verified flag clear is refused").toBe(true);
      expect(await acc.signedIn(bad.browser), "and creates no session").toBe(false);
      const erin = await acc.signIn("erin");
      expect(erin.askedForCode, "erin has no factor").toBe(false);
      expect(await acc.signedIn(erin.browser)).toBe(true);
    });

    it("TC-AUTH-043 (a) the recovery codes carry the stated form and are not shown twice", async () => {
      // REQ-SEC-077, REQ-CRYPT-111 item 8
      const codes = acc.holder("carol").recoveryCodes ?? [];
      expect(codes, "the set carol received at fixture setup").toHaveLength(10);
      expect(new Set(codes).size).toBe(10);
      for (const c of codes) expect(c, "four groups of four Crockford characters").toMatch(/^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}$/);
      const enrolment = acc.holder("carol").enrolment;
      expect(enrolment, "the harness kept the page that showed the codes").toBeDefined();
      const shown = (enrolment as NonNullable<typeof enrolment>).enrolled.confirmPage;
      expect(shown.header("cache-control") ?? "", "the page that showed the codes is never cached").toContain("no-store");
      expect(shown.header("referrer-policy")).toBe("no-referrer");
      const needles = [...codes, ...codes.map((c) => c.toLowerCase())];
      expect(grep(Buffer.from((enrolment as NonNullable<typeof enrolment>).browser.requested.join("\n")), needles), "no URL of the browser that saw them carried a code").toEqual([]);
      expect(grep(Buffer.from((await (enrolment as NonNullable<typeof enrolment>).browser.get(shown.url)).html), needles), "a second GET of the page that showed them shows none").toEqual([]);
      const s = await acc.pageSession("carol");
      for (const p of [await s.browser.get("/account/factors"), await s.browser.get("/stepup")]) expect(grep(Buffer.from(p.html), needles), "reloading shows no code").toEqual([]);
    });

    it("TC-AUTH-043 (c) a recovery code with a wrong password is refused like a wrong password", async () => {
      // REQ-SEC-077 item 1, 075: the recovery code goes in the same request as the wrong password, and again at a code step if the server shows one.
      const attempt = async (password: string, withCode: boolean): Promise<Pg> => {
        const b = acc.newBrowser();
        const form = await b.get("/signin");
        const code = withCode ? usedCode : "";
        let page = await b.submit(form, { field: "password" }, { username: "frank", password }, withCode ? [[CONTRACT.codeField, code]] : []);
        if (withCode && page.hasForm({ field: CONTRACT.codeField })) page = await b.submit(page, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: code });
        return page;
      };
      const usedCode = acc.nextRecoveryCode("frank");
      const bad = await attempt("not-his-password-0000", true);
      const base = await attempt("not-his-password-0001", false);
      expect(shape(bad), "equal to a wrong password with no code").toBe(shape(base));
      // The control reuses the code the wrong-password attempt carried: it shows that attempt did not consume it.
      const control = await acc.signIn("frank", { factor: "recovery", code: usedCode });
      expect(await acc.recoveryLive(control.browser), `control: the code was valid, so the password was the only thing wrong (the answer: ${control.page.status} ${control.page.url.pathname}: ${control.page.text.replace(/\s+/g, " ").slice(0, 300)})`).toBe(true);
    });

    it("TC-AUTH-043 (d) a recovery code is single use, also for two sign-ins at the same moment", async () => {
      // REQ-SEC-077
      const code = acc.nextRecoveryCode("dave");
      // The two password steps one after the other (the server holds an account off while another attempt on it is in flight); the two codes are posted together.
      await acc.settle("dave");
      const prepared: { b: Browser; codePage: Pg }[] = [];
      for (let i = 0; i < 2; i++) {
        const b = acc.newBrowser();
        const form = await b.get("/signin");
        prepared.push({ b, codePage: await b.submit(form, { field: "password" }, { username: "dave", password: pwOf("dave") }) });
      }
      const posted = await Promise.all(prepared.map((x) => x.b.submit(x.codePage, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: code })));
      for (const page of posted) acc.absorbRecoverySet("dave", page); // the one that won shows dave's new set; the old one is gone
      const sessions = await Promise.all(prepared.map((x) => acc.recoveryLive(x.b)));
      expect(sessions.filter(Boolean).length, "at most one recovery session starts").toBeLessThanOrEqual(1);
      const control = await acc.signIn("dave", { factor: "recovery" });
      expect(await acc.recoveryLive(control.browser), "control: another unused code starts a session").toBe(true);
    });

    it("TC-AUTH-040 (a) to (c), (i) passkey ceremony checks at step-up", async () => {
      // REQ-SEC-074, 027
      const refused = async (label: string, bend: Parameters<typeof acc.stepUpPasskey>[2]): Promise<void> => {
        const b = await stale("frank");
        const r = await acc.stepUpPasskey(b, "frank", bend);
        expect(r.refused, label).toBe(true);
        await expectFreshHolds(w, b, "frank", `${label}: no window`);
      };
      await refused("(a) user verified flag clear", { uv: false });
      await refused("(b) another port", { origin: otherPort });
      await refused("(b) another host", { origin: "http://example.test" });
      await refused("(c) another relying party ID", { rpId: "example.test" });
      const b = await stale("frank");
      expect((await acc.stepUpPasskey(b, "frank")).refused, "(i) control: a correct assertion").toBe(false);
      await expectConfirmSucceeds(w, b, "frank", "(i) starts the window");
    });

    it("TC-AUTH-040 (a) to (c) at sign-in: flag clear, another origin, another relying party ID", async () => {
      // REQ-SEC-074 (also at sign-in)
      const bends: [string, NonNullable<Parameters<typeof acc.stepUpPasskey>[2]>][] = [
        ["(a) user verified flag clear", { uv: false }],
        ["(b) another port", { origin: otherPort }],
        ["(b) another host", { origin: "http://example.test" }],
        ["(c) another relying party ID", { rpId: "example.test" }],
      ];
      for (const [label, bend] of bends) {
        const b = await afterPassword("frank");
        const r = await acc.ceremony({ optionsBrowser: b, as: "frank", optionsPurpose: "signin", bend });
        expect(r.refused, `${label} at sign-in is refused`).toBe(true);
        expect(await acc.signedIn(b), `${label} at sign-in creates no session`).toBe(false);
      }
    });

    it("TC-AUTH-040 (d) a response to a challenge already used, or never issued, is refused", async () => {
      // REQ-SEC-074 item 2 ("works once"). The "no window" clause is not observable in the session whose first use was legitimate.
      const s = (await acc.pageSession("frank")).browser;
      const first = await acc.ceremonyOptions(s, "stepup");
      const holder = acc.holder("frank").authenticator;
      const assertion = holder?.assert({ challenge: first.options.challenge, rpId: first.options.rpId, allowCredentials: first.options.allowCredentials }, {});
      const csrf = (await s.get("/stepup")).csrf();
      const one = await s.postJson(CONTRACT.webauthnVerify, { purpose: "stepup", response: assertion }, csrf);
      expect(one.status, "the first use of the challenge is accepted").toBeLessThan(400);
      const second = await acc.ceremonyOptions(s, "stepup");
      expect(second.options.challenge, "a new challenge was issued").not.toBe(first.options.challenge);
      const csrf2 = (await s.get("/stepup")).csrf();
      const again = await s.postJson(CONTRACT.webauthnVerify, { purpose: "stepup", response: assertion }, csrf2);
      expect(again.status >= 400, "the identical earlier response is refused").toBe(true);
      const resigned = await acc.ceremony({ optionsBrowser: s, as: "frank", optionsPurpose: "stepup", bend: { challenge: first.options.challenge as string } });
      expect(resigned.refused, "a fresh correct signature over the used challenge is refused").toBe(true);
      const never = await acc.stepUpPasskey((await acc.pageSession("frank")).browser, "frank", { challenge: "AAAA" });
      expect(never.refused, "a challenge never issued is refused").toBe(true);
    });

    it("TC-AUTH-040 (e) expired, another session's and the other purpose's challenges are refused", async () => {
      // REQ-SEC-074
      const s1 = await acc.pageSession("frank");
      const s2 = await acc.pageSession("frank");
      const b1 = s1.browser;
      const b2 = s2.browser;
      await jump(11 * 60);
      const other = await acc.ceremony({ optionsBrowser: b1, verifyBrowser: b2, as: "frank", optionsPurpose: "stepup" });
      expect(other.refused, "a challenge issued to another page session of frank's").toBe(true);
      // A sign-in challenge at step-up: the options come from frank's half-finished sign-in, which is then finished with a TOTP code in the same browser; the assertion
      // over the sign-in challenge is then posted there as a step-up. (The reverse, a step-up challenge at sign-in, can only be made across sessions: see below.)
      await acc.settle("frank");
      const halfIn = acc.newBrowser();
      const signinPage = await halfIn.submit(await halfIn.get("/signin"), { field: "password" }, { username: "frank", password: pwOf("frank") });
      expect(signinPage.hasForm({ field: CONTRACT.codeField }), "frank's password step asks for a second factor").toBe(true);
      const signinOptions = await acc.ceremonyOptions(halfIn, "signin");
      expect(signinOptions.status, "the sign-in options are issued").toBe(200);
      const signinAssertion = acc.holder("frank").authenticator?.assert({ challenge: signinOptions.options.challenge, rpId: signinOptions.options.rpId, allowCredentials: signinOptions.options.allowCredentials }, {});
      // Asking for the sign-in options issued a new anti-CSRF token; the code form is posted with the browser's current one.
      const csrfName = Object.keys(signinPage.hidden()).find((n) => /csrf|token/i.test(n));
      const currentCsrf = await acc.csrfOf(halfIn, "/signin");
      const finished = await halfIn.submit(signinPage, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: await acc.code("frank"), ...(csrfName && currentCsrf ? { [csrfName]: currentCsrf } : {}) });
      expect(await acc.signedIn(halfIn), `frank's sign-in was finished with his code (${finished.status} ${finished.url.pathname}: ${finished.text.replace(/\s+/g, " ").slice(0, 160)}; ${await a.guardState()})`).toBe(true);
      const crossUp = await halfIn.postJson(CONTRACT.webauthnVerify, { purpose: "stepup", response: signinAssertion }, (await halfIn.get("/stepup")).csrf());
      expect(crossUp.status >= 400, "a sign-in challenge at step-up").toBe(true);
      const half = await afterPassword("frank");
      const crossIn = await acc.ceremony({ optionsBrowser: b1, verifyBrowser: half, as: "frank", optionsPurpose: "stepup", verifyPurpose: "signin" });
      expect(crossIn.refused, "a step-up challenge at sign-in").toBe(true);
      expect(await acc.signedIn(half), "and no session").toBe(false);
      const { options } = await acc.ceremonyOptions(b1, "stepup");
      const assertion = acc.holder("frank").authenticator?.assert({ challenge: options.challenge, rpId: options.rpId, allowCredentials: options.allowCredentials }, {});
      await jump(6 * 60);
      const csrf = (await b1.get("/stepup")).csrf();
      const late = await b1.postJson(CONTRACT.webauthnVerify, { purpose: "stepup", response: assertion }, csrf);
      expect(late.status >= 400, "a response to a challenge more than 5 minutes old").toBe(true);
      await expectFreshHolds(w, b1, "frank", "none of them started a window");
    });

    it("TC-AUTH-040 (f) frank's passkey answering carol's challenge fails, with and without carol's allowCredentials honoured", async () => {
      // REQ-SEC-074 item 5 (spec follow-up SF1: carol binds a passkey of her own so her list is not empty)
      if ((acc.holder("carol").authenticator?.credentials().length ?? 0) === 0) {
        const c = (await acc.pageSession("carol")).browser;
        await acc.stepUpTotp(c, "carol");
        expect((await acc.enrolPasskey(c, "carol")).status, "carol binds a passkey of her own").toBe(200);
      }
      const carol = await stale("carol");
      const { options } = await acc.ceremonyOptions(carol, "stepup");
      expect((options.allowCredentials ?? []).length, "carol's challenge lists her own passkey").toBeGreaterThan(0);
      for (const ignore of [false, true]) {
        const r = await acc.ceremony({ optionsBrowser: carol, as: "frank", optionsPurpose: "stepup", bend: ignore ? { ignoreAllowCredentials: true } : {} });
        expect(r.refused, `at step-up, allowCredentials ${ignore ? "ignored" : "honoured"}`).toBe(true);
      }
      await expectFreshHolds(w, carol, "carol", "no window started in carol's session");
      // Spec follow-up Q1 (decided): the verify response equals the verify response to an unknown credential, and the page the browser shows next equals the wrong-password page.
      const wrongPw = await acc.signIn("carol", { password: "not-the-password-0000", factor: "none" });
      const unknownHalf = await afterPassword("carol");
      const unknown = await acc.ceremony({ optionsBrowser: unknownHalf, as: "frank", optionsPurpose: "signin", bend: { unknownCredential: true, ignoreAllowCredentials: true } });
      expect(unknown.refused, "control: an unknown credential is refused").toBe(true);
      const unknownNext = await unknownHalf.get("/signin/refused"); // where the server sends the browser after a refused passkey at sign-in
      for (const ignore of [false, true]) {
        const half = await afterPassword("carol");
        const r = await acc.ceremony({ optionsBrowser: half, as: "frank", optionsPurpose: "signin", bend: ignore ? { ignoreAllowCredentials: true } : {} });
        expect(r.refused, `at sign-in, allowCredentials ${ignore ? "ignored" : "honoured"}`).toBe(true);
        expect(await acc.signedIn(half), "no session for carol or frank").toBe(false);
        // An authenticator that declines to answer (the honoured list) sends nothing to compare: the response comparison applies where a verify was posted.
        if (r.status !== 0) {
          expect(r.status, `the verify status equals the unknown credential's (${r.text.slice(0, 80)}; ${await a.guardState()})`).toBe(unknown.status);
          expect(r.text.replace(/\s+/g, ""), "the verify response equals the unknown credential's").toBe(unknown.text.replace(/\s+/g, ""));
        }
        const next = await half.get("/signin/refused");
        expect(shape(next), "the page shown next equals the one after an unknown credential").toBe(shape(unknownNext));
        expect(shape(next), `and the wrong-password page (${differ(shape(next), shape(wrongPw.page))})`).toBe(shape(wrongPw.page));
      }
    });

    it("TC-AUTH-040 (g) an assertion by a credential frank removed is refused", async () => {
      // REQ-SEC-074
      const s = (await acc.pageSession("frank")).browser;
      await acc.stepUpTotp(s, "frank");
      const before = acc.holder("frank").authenticator?.credentials().map((c) => c.id) ?? [];
      // A conformant factors page carries no credential ID (TC-AUTH-045): the new passkey's removal form is the one that was not there before it was bound.
      const key = (f: { action: string }): string => f.action; // the action carries the factor's reference; the fields hold a token that changes with every page load
      const removals = async (): Promise<Map<string, ReturnType<Pg["forms"]>[number]>> => new Map(acc.removalForms(await s.get("/account/factors"), "passkey").map((f) => [key(f), f]));
      const known = await removals();
      // The authenticator refuses a registration that lists its own credential as excluded; a second passkey of his is a second credential made without that refusal.
      expect((await acc.enrolPasskey(s, "frank", { ignoreExclude: true })).status, "frank binds a second passkey").toBe(200);
      const added = (acc.holder("frank").authenticator?.credentials().map((c) => c.id) ?? []).find((id) => !before.includes(id));
      expect(added, "the new credential").toBeDefined();
      const page = await s.get("/account/factors");
      const fresh = acc.removalForms(page, "passkey").filter((f) => !known.has(key(f)));
      expect(fresh.length, "exactly one removal form is new after the binding").toBe(1);
      await s.submitForm(page, fresh[0] as NonNullable<(typeof fresh)[0]>);
      // Control: his other passkey still steps up.
      const control = await stale("frank");
      expect((await acc.stepUpPasskey(control, "frank", { credentialId: before[0] as string, ignoreAllowCredentials: true })).refused, "control: frank's remaining passkey steps up").toBe(false);
      const probe = await stale("frank");
      const r = await acc.stepUpPasskey(probe, "frank", { credentialId: added as string, ignoreAllowCredentials: true });
      expect(r.refused, "the removed credential does not step up").toBe(true);
      await expectFreshHolds(w, probe, "frank", "and starts no window");
    });

    it("TC-AUTH-040 (h) a registration with the user verified flag clear binds nothing", async () => {
      // REQ-SEC-074
      const { user, browser } = await fresh("t40h", true);
      await acc.stepUpTotp(browser, user);
      const reg = await acc.enrolPasskey(browser, user, { uv: false });
      expect(reg.status >= 400, "refused").toBe(true);
      const page = await browser.get("/account/factors");
      expect(page.forms().some((f) => /remove/.test(f.action) && /passkey/i.test(f.text)), "the factors page lists no passkey").toBe(false);
      const { options } = await acc.ceremonyOptions(browser, "stepup");
      expect((options.allowCredentials ?? []).length, "the step-up options carry no passkey").toBe(0);
      acc.holder(user).authenticator = undefined;
      expect((await acc.enrolPasskey(browser, user)).status, "control: an honest registration in the same session succeeds").toBe(200);
    });

    it("TC-AUTH-040 (j) while the account is disabled the correct password and assertion give the wrong-password response", async () => {
      // REQ-SEC-074, REQ-SEC-062 (a scratch account stands in for frank so the fixture's frank stays usable)
      const user = uniq("t40j");
      await a.addUser({ username: user, password: pwOf(user), groups: ["G-fin"] });
      const s = (await acc.pageSession(user)).browser;
      await acc.enrolTotp(s, user);
      await acc.stepUpTotp(s, user);
      expect((await acc.enrolPasskey(s, user)).status).toBe(200);
      const wrongPw = await acc.signIn(user, { password: "not-the-password-0000", factor: "none" });
      await a.disableUser(user);
      const half = await acc.signIn(user, { factor: "none" });
      const r = half.askedForCode ? await acc.ceremony({ optionsBrowser: half.browser, as: user, optionsPurpose: "signin" }) : { refused: true, status: 0, text: "" };
      expect(r.refused, "the assertion is refused").toBe(true);
      expect(await acc.signedIn(half.browser), "no session").toBe(false);
      expect(shape(half.page), "the password step answers like a wrong password").toBe(shape(wrongPw.page));
    });

    it("TC-AUTH-040 (j) the user handle the server sends is 32 bytes and is no other value the server returns", async () => {
      // REQ-SEC-074 item 6
      const s = await acc.pageSession("frank");
      const { options } = await acc.ceremonyOptions(s.browser, "register");
      const id = Buffer.from(options.user.id as string, "base64url");
      expect(id).toHaveLength(32);
      const handle = await w.handle("frank");
      expect(options.user.id).not.toBe(handle);
      expect(id.equals(Buffer.from(handle, "utf8")), "the bytes are not the person handle's").toBe(false);
      if (/^[0-9a-f]+$/i.test(handle)) expect(id.equals(Buffer.from(handle, "hex")), "nor its hex decoding").toBe(false);
      expect(options.user.id).not.toBe("frank");
      expect(grep(Buffer.from([...s.browser.requested, ...(await acc.holder("frank").enrolment?.browser.requested ?? [])].join("\n")), [id]), "no URL carried the user ID").toEqual([]);
    });
  });
}
