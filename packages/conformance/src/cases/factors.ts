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
import type { Browser, Pg } from "../pages.js";
import { confirmsNow, shape, stepUpAccepted, uniq } from "./approval-support.js";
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
  const consent = async (cookie: string): Promise<boolean> => {
    const { res } = await a.authorize(cookie, w.client("claude"));
    return res.status === 200 && (await res.text()).includes('name="decision"');
  };
  /** A response with the per-request parts removed, for "equal as compared in TC-AUTH-030 (e)". */
  const shape = (p: Pg): string =>
    JSON.stringify({
      status: p.status,
      cookies: p.headers.getSetCookie().map((c) => c.split("=")[0]),
      body: p.html.replace(/value="[^"]*"/g, 'value=""').replace(/[0-9a-f]{16,}/gi, "#").replace(/\d{4}-\d\d-\d\dT[\d:.]+Z?/g, "T"),
    });
  const pendingUri = (p: Pg): ReturnType<typeof parseOtpauth> => parseOtpauth(p.html.match(/otpauth:\/\/totp\/[^\s"'<>]+/)?.[0]?.replace(/&amp;/g, "&") ?? "");

  describe("TC-AUTH second factors", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-AUTH-038 (a) time steps: t-1, t and t+1 are accepted, t-2 and t+2 are refused", async () => {
      // REQ-SEC-073
      for (const k of [-2, -1, 0, 1, 2]) {
        const s = await acc.pageSession("carol");
        await pastSteps("carol", 3);
        const pg = await acc.stepUpTotp(s.browser, "carol", { code: await acc.code("carol", { k, reuse: true }) });
        acc.noteStepUsed("carol", stepOf(now()) + k);
        expect(stepUpAccepted(pg), `k = ${k}`).toBe(Math.abs(k) <= 1);
      }
    });

    it("TC-AUTH-038 (b) replay: a code is accepted once, an older one never, two at once at most once", async () => {
      // REQ-SEC-073
      const s1 = await acc.pageSession("carol");
      const s2 = await acc.pageSession("carol");
      await pastSteps("carol", 3);
      const t = await acc.code("carol", { reuse: true });
      acc.noteStepUsed("carol", stepOf(now()));
      expect(stepUpAccepted(await acc.stepUpTotp(s1.browser, "carol", { code: t })), "the code of step t").toBe(true);
      expect(stepUpAccepted(await acc.stepUpTotp(s2.browser, "carol", { code: t })), "the same code in a second page session").toBe(false);
      expect(stepUpAccepted(await acc.stepUpTotp(s2.browser, "carol", { code: await acc.code("carol", { k: -1, reuse: true }) })), "the code of t-1, never accepted before").toBe(false);
      await jump(30);
      const t1 = await acc.code("carol");
      expect(stepUpAccepted(await acc.stepUpTotp(s2.browser, "carol", { code: t1 })), "the code of t+1").toBe(true);
      await jump(30);
      const next = await acc.code("carol");
      const both = await Promise.all([acc.stepUpTotp(s1.browser, "carol", { code: next }), acc.stepUpTotp(s2.browser, "carol", { code: next })]);
      expect(both.filter(stepUpAccepted).length, "two page sessions present the same code at the same moment").toBeLessThanOrEqual(1);
    });

    it("TC-AUTH-038 (c) the secret comes from the server only", async () => {
      // REQ-SEC-073 item 4
      const { user, browser } = await fresh("tt", false);
      const mine = Buffer.from("harness-chosen-secret-20");
      const mine32 = base32Encode(mine, false);
      const names = ["secret", "totp_secret", "seed", "key", "otp_secret", "shared_secret", "base32", "uri", "otpauth", "totp"];
      const start = await browser.submit(await browser.get("/account/factors"), { action: START }, Object.fromEntries(names.map((n) => [n, mine32])));
      expect(start.html, "the server ignored the secret the harness sent").not.toContain(mine32);
      if (start.hasForm({ action: CONFIRM })) await browser.submit(start, { action: CONFIRM }, { code: totpAt(mine, now()) });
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
      expect(e.startPage.header("cache-control")).toContain("no-store");
      expect(e.startPage.header("referrer-policy")).toBe("no-referrer");
      for (const r of loadedResources(e.startPage.html)) expect(new URL(r, a.baseUrl).origin, `the enrolment page loads ${r} from its own origin only`).toBe(a.baseUrl.origin);
      for (const f of [base32Encode(e.secret, false), e.secret.toString("hex"), e.secret.toString("base64")]) expect(b.requested.some((u) => u.includes(f)), "no URL carried the secret").toBe(false);
      const later = [e.confirmPage, await b.get("/account/factors"), await b.get("/stepup")];
      expect(grep(Buffer.from(later.map((p) => p.html).join("\n")), [e.secret]), "after the confirmation no page carries the secret").toEqual([]);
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
    });

    it("TC-AUTH-041 (a) only a TOTP code or a passkey assertion starts the window", async () => {
      // REQ-SEC-027, 048, 077 item 4
      const stale = async (user: string): Promise<{ browser: Browser }> => {
        const s = await acc.pageSession(user);
        await jump(11 * 60);
        return s;
      };
      const carol = await stale("carol");
      expect((await confirmsNow(w, carol.browser)).published, "stale: FRESH holds").toBe(false);
      const viaRecovery = await stale("carol");
      await acc.stepUpTotp(viaRecovery.browser, "carol", { code: acc.nextRecoveryCode("carol") });
      expect((await confirmsNow(w, viaRecovery.browser)).published, "after a recovery code").toBe(false);
      // The cookies set at an earlier sign-in, presented again after sign-out.
      const first = await acc.pageSession("carol");
      const earlier = [...first.browser.jar.seen];
      await a.signOut(first.browser.jar.header());
      const replay = acc.newBrowser();
      for (const line of earlier) replay.jar.absorb(new Response(null, { headers: { "set-cookie": line } }));
      await jump(11 * 60);
      expect((await confirmsNow(w, replay)).published, "after her earlier cookies").toBe(false);
      const ok = await stale("carol");
      await acc.stepUpTotp(ok.browser, "carol");
      expect((await confirmsNow(w, ok.browser)).published, "a TOTP code makes the same confirm succeed").toBe(true);
      const frank = await stale("frank");
      expect((await acc.stepUpPasskey(frank.browser, "frank")).refused, "frank's passkey assertion is accepted").toBe(false);
    });

    it("TC-AUTH-041 (b) the window is absolute: 10 minutes and 1 second ends it", async () => {
      // REQ-SEC-027
      const s = await acc.pageSession("carol");
      await jump(60);
      await acc.stepUpTotp(s.browser, "carol");
      for (let i = 0; i < 10; i++) {
        await jump(60);
        await s.browser.get("/approvals");
      }
      await jump(1);
      expect((await confirmsNow(w, s.browser)).published, "refused as FRESH 10 minutes and 1 second after the step-up").toBe(false);
    });

    it("TC-AUTH-041 (c) one session: a step-up in browser B1 does not make browser B2 fresh", async () => {
      // REQ-SEC-027 item 3
      const b1 = await acc.pageSession("carol");
      const b2 = await acc.pageSession("carol");
      await jump(11 * 60);
      await acc.stepUpTotp(b1.browser, "carol");
      expect((await confirmsNow(w, b2.browser)).published, "FRESH holds in B2").toBe(false);
    });

    it("TC-AUTH-042 (a) the OAuth flow asks for the code", async () => {
      // REQ-SEC-017 items 1 and 2
      const none = await acc.signIn("carol", { factor: "none" });
      expect(none.askedForCode).toBe(true);
      expect(await consent(none.browser.jar.header()), "no authorization code with the password only").toBe(false);
      const wrongCode = await acc.signIn("carol", { factor: "typed", code: "000000" });
      expect(await consent(wrongCode.browser.jar.header()), "nor with a wrong code").toBe(false);
      const wrongPw = await acc.signIn("carol", { password: "not-her-password-0000", factor: "none" });
      expect(shape(wrongCode.page), "the wrong code answers like a wrong password").toBe(shape(wrongPw.page));
      expect(await consent((await acc.signIn("carol")).browser.jar.header()), "a correct code issues a token flow").toBe(true);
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
    });

    it("TC-AUTH-042 (c) an earlier password-only session does not reach /authorize once a factor is bound", async () => {
      // REQ-SEC-017 item 1
      const user = uniq("te");
      await a.addUser({ username: user, password: pwOf(user), groups: ["G-fin"] });
      const b1 = (await acc.signIn(user)).browser;
      const b2 = (await acc.signIn(user)).browser;
      await acc.enrolTotp(b2, user);
      expect(await consent(b1.jar.header()), "the code is asked before any authorization code").toBe(false);
    });

    it("TC-AUTH-042 (d) a passkey with user verification in place of the code; erin without a factor signs in with her password", async () => {
      // REQ-SEC-017, 074
      expect((await acc.stepUpPasskey((await acc.pageSession("frank")).browser, "frank")).refused, "control: a correct assertion").toBe(false);
      expect((await acc.stepUpPasskey((await acc.pageSession("frank")).browser, "frank", { uv: false })).refused, "uv clear is refused").toBe(true);
      const erin = await acc.signIn("erin");
      expect(erin.askedForCode, "erin has no factor").toBe(false);
      expect(await acc.signedIn(erin.browser)).toBe(true);
    });

    it("TC-AUTH-043 (a) the recovery codes carry the stated form and are not shown twice", async () => {
      // REQ-SEC-077, REQ-CRYPT-111 item 8
      const codes = acc.holder("carol").recoveryCodes ?? [];
      expect(codes, "the set carol received at fixture setup").toHaveLength(10);
      expect(new Set(codes).size).toBe(10);
      for (const c of codes) expect(c).toMatch(/^[0-9A-HJKMNP-TV-Z]{16}$/);
      const s = await acc.pageSession("carol");
      for (const p of [await s.browser.get("/account/factors"), await s.browser.get("/stepup")]) for (const c of codes) expect(p.html, "reloading shows no code").not.toContain(c);
      for (const c of codes) for (const u of s.browser.requested) expect(u).not.toContain(c);
    });

    it("TC-AUTH-043 (c) a recovery code with a wrong password is refused like a wrong password", async () => {
      // REQ-SEC-077 item 1, 075
      const bad = await acc.signIn("frank", { password: "not-his-password-0000", factor: "recovery" });
      const base = await acc.signIn("frank", { password: "not-his-password-0001", factor: "none" });
      expect(shape(bad.page)).toBe(shape(base.page));
    });

    it("TC-AUTH-043 (d) a recovery code is single use, also for two sign-ins at the same moment", async () => {
      // REQ-SEC-077
      const code = acc.nextRecoveryCode("dave");
      const results = await Promise.all([acc.signIn("dave", { factor: "recovery", code }), acc.signIn("dave", { factor: "recovery", code })]);
      const sessions = await Promise.all(results.map((r) => acc.signedIn(r.browser)));
      expect(sessions.filter(Boolean).length, "at most one recovery session starts").toBeLessThanOrEqual(1);
    });

    it("TC-AUTH-040 (a) to (d), (h) passkey ceremony checks at step-up and registration", async () => {
      // REQ-SEC-074, 027
      const refused = async (label: string, bend: Parameters<typeof acc.stepUpPasskey>[2]): Promise<void> => {
        const s = await acc.pageSession("frank");
        await jump(11 * 60);
        const r = await acc.stepUpPasskey(s.browser, "frank", bend);
        expect(r.refused, label).toBe(true);
        expect((await confirmsNow(w, s.browser)).published, `${label}: no window, FRESH still holds`).toBe(false);
      };
      const port = Number(a.baseUrl.port || 80);
      await refused("(a) user verified flag clear", { uv: false });
      await refused("(b) another port", { origin: `${a.baseUrl.protocol}//${a.baseUrl.hostname}:${port + 1}` });
      await refused("(b) another host", { origin: "http://example.test" });
      await refused("(c) another relying party ID", { rpId: "example.test" });
      await refused("(d) a challenge never issued", { challenge: "AAAA" });
      const ok = await acc.stepUpPasskey((await acc.pageSession("frank")).browser, "frank");
      expect(ok.refused, "control: a correct assertion").toBe(false);
      const reg = await acc.enrolPasskey((await acc.pageSession("dave")).browser, "dave", { uv: false });
      expect(reg.status >= 400, "(h) a registration with the user verified flag clear is refused").toBe(true);
    });

    it("TC-AUTH-040 (j) the user handle the server sends is 32 bytes and is no other value the server returns", async () => {
      // REQ-SEC-074 item 6
      const s = await acc.pageSession("frank");
      const { options } = await acc.ceremonyOptions(s.browser, "register");
      expect(Buffer.from(options.user.id as string, "base64url")).toHaveLength(32);
      expect(options.user.id).not.toBe(await w.handle("frank"));
    });

    /** frank (or another) after the correct password, before any second factor: the browser holds the half-finished sign-in. */
    const afterPassword = async (user: string): Promise<Browser> => {
      const r = await acc.signIn(user, { factor: "none" });
      expect(r.askedForCode, `${user}: the password step asks for a second factor`).toBe(true);
      return r.browser;
    };

    it("TC-AUTH-040 (a) to (c) at sign-in: flag clear, another origin, another relying party ID", async () => {
      // REQ-SEC-074 (also at sign-in)
      const port = Number(a.baseUrl.port || 80);
      const bends: [string, NonNullable<Parameters<typeof acc.stepUpPasskey>[2]>][] = [
        ["(a) user verified flag clear", { uv: false }],
        ["(b) another port", { origin: `${a.baseUrl.protocol}//${a.baseUrl.hostname}:${port + 1}` }],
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

    it("TC-AUTH-040 (d) a response to a challenge already used is refused", async () => {
      // REQ-SEC-074
      const s = (await acc.pageSession("frank")).browser;
      const first = await acc.stepUpPasskey(s, "frank");
      expect(first.refused, "the first use is the control").toBe(false);
      const { options } = await acc.ceremonyOptions(s, "stepup");
      const assertion = acc.holder("frank").authenticator?.assert({ challenge: options.challenge, rpId: options.rpId, allowCredentials: options.allowCredentials }, {});
      const csrf = (await s.get("/stepup")).csrf();
      const one = await s.postJson("/webauthn/verify", { purpose: "stepup", response: assertion }, csrf);
      expect(one.status, "a response to a fresh challenge").toBeLessThan(400);
      await jump(11 * 60);
      const again = await s.postJson("/webauthn/verify", { purpose: "stepup", response: assertion }, csrf);
      expect(again.status >= 400, "the same response a second time is refused and starts no window").toBe(true);
      expect((await confirmsNow(w, s)).published, "FRESH still holds").toBe(false);
    });

    it("TC-AUTH-040 (e) expired, another session's and the other purpose's challenges are refused", async () => {
      // REQ-SEC-074
      const s1 = (await acc.pageSession("frank")).browser;
      const s2 = (await acc.pageSession("frank")).browser;
      await jump(11 * 60);
      const other = await acc.ceremony({ optionsBrowser: s1, verifyBrowser: s2, as: "frank", optionsPurpose: "stepup" });
      expect(other.refused, "a challenge issued to another page session of frank's").toBe(true);
      const crossUp = await acc.ceremony({ optionsBrowser: s1, as: "frank", optionsPurpose: "signin", verifyPurpose: "stepup" });
      expect(crossUp.refused, "a sign-in challenge at step-up").toBe(true);
      const half = await afterPassword("frank");
      const crossIn = await acc.ceremony({ optionsBrowser: s1, verifyBrowser: half, as: "frank", optionsPurpose: "stepup", verifyPurpose: "signin" });
      expect(crossIn.refused, "a step-up challenge at sign-in").toBe(true);
      expect(await acc.signedIn(half), "and no session").toBe(false);
      const { options } = await acc.ceremonyOptions(s1, "stepup");
      const assertion = acc.holder("frank").authenticator?.assert({ challenge: options.challenge, rpId: options.rpId, allowCredentials: options.allowCredentials }, {});
      await jump(6 * 60);
      const csrf = (await s1.get("/stepup")).csrf();
      const late = await s1.postJson("/webauthn/verify", { purpose: "stepup", response: assertion }, csrf);
      expect(late.status >= 400, "a response to a challenge more than 5 minutes old").toBe(true);
      expect((await confirmsNow(w, s1)).published, "none of them started a window").toBe(false);
    });

    it("TC-AUTH-040 (f) frank's passkey answering carol's challenge fails, with and without carol's allowCredentials honoured", async () => {
      // REQ-SEC-074 item 5 (spec follow-up SF1: carol binds a passkey of her own so her list is not empty)
      if ((acc.holder("carol").authenticator?.credentials().length ?? 0) === 0) {
        const c = (await acc.pageSession("carol")).browser;
        await acc.stepUpTotp(c, "carol");
        expect((await acc.enrolPasskey(c, "carol")).status, "carol binds a passkey of her own").toBe(200);
      }
      const carol = (await acc.pageSession("carol")).browser;
      for (const ignore of [false, true]) {
        const r = await acc.ceremony({ optionsBrowser: carol, as: "frank", optionsPurpose: "stepup", bend: ignore ? { ignoreAllowCredentials: true } : {} });
        expect(r.refused, `at step-up, allowCredentials ${ignore ? "ignored" : "honoured"}`).toBe(true);
      }
      const wrongPw = await acc.signIn("carol", { password: "not-the-password-0000", factor: "none" });
      for (const ignore of [false, true]) {
        const half = await afterPassword("carol");
        const r = await acc.ceremony({ optionsBrowser: half, as: "frank", optionsPurpose: "signin", bend: ignore ? { ignoreAllowCredentials: true } : {} });
        expect(r.refused, `at sign-in, allowCredentials ${ignore ? "ignored" : "honoured"}`).toBe(true);
        expect(await acc.signedIn(half), "no session for carol or frank").toBe(false);
        if (r.status !== 0) expect(r.text.length > 0 || r.status >= 400, `the response: ${shape(wrongPw.page)}`).toBe(true);
      }
      expect((await confirmsNow(w, carol)).published, "no window started in carol's session").toBe(false);
    });

    it("TC-AUTH-040 (g) an assertion by a credential frank removed is refused", async () => {
      // REQ-SEC-074
      const s = (await acc.pageSession("frank")).browser;
      await acc.stepUpTotp(s, "frank");
      const before = acc.holder("frank").authenticator?.credentials().map((c) => c.id) ?? [];
      expect((await acc.enrolPasskey(s, "frank")).status, "frank binds a second passkey").toBe(200);
      const added = (acc.holder("frank").authenticator?.credentials().map((c) => c.id) ?? []).find((id) => !before.includes(id));
      expect(added, "the new credential").toBeDefined();
      const page = await s.get("/account/factors");
      const form = page.forms().find((f) => /remove/.test(f.action) && /passkey/i.test(f.text) && f.fields.some(([, v]) => v === added) || /remove/.test(f.action) && f.action.includes(String(added)));
      if (form) await s.submitForm(page, form);
      const probe = (await acc.pageSession("frank")).browser;
      const r = await acc.stepUpPasskey(probe, "frank", { credentialId: added as string, ignoreAllowCredentials: true });
      expect(r.refused, "the removed credential neither steps up").toBe(true);
      expect((await confirmsNow(w, probe)).published, "nor starts a window").toBe(false);
    });

    it("TC-AUTH-040 (j) a disabled account: the correct password then the correct assertion gives the wrong-password response", async () => {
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
  });
}
