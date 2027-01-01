// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Passkey sign-in without an account name (REQ-SEC-074 item 8; slice 2d, plan Task 9): every "where the server offers passkey sign-in" clause of TC-AUTH-039 (e), (f) and (j),
// TC-AUTH-040 (a) to (c), (e), (f), (j), (k) and (l), TC-AUTH-030 (d), (g) and (j), and TC-AUTH-042 (d). Written from the spec text on main
// (spec/security/conformance-cases.md section 5) and from the page contract at the top of src/pages.ts, never from the server. The sign-in is driven through the real
// routes (`AccountDriver.passkeyAttempt`, `passkeyAssert`): options with purpose `passkey` and no account name, then the harness authenticator's discoverable assertion with its
// user handle. No test seam binds, reads or seeds a credential. The runs that disable an account or its password sign-in use a scratch account that stands in for frank
// (a fixture factor stays intact for the rest of the run), as the earlier TC-AUTH-040 runs do.
// Declared by the server (`GET /__test/limits`, `passkeySignIn`): A, S and the bound on open attempts for TC-AUTH-040 (l). A server that offers passkey sign-in and does
// not declare them fails that case with the missing declaration named, never skips it.
// Interpretation for (f) at passkey sign-in: the text names carol's challenge and carol's `allowCredentials`; passkey sign-in has no carol, so the run takes the options a page
// session of carol's holds for her step-up, makes frank's authenticator answer them (with and without her list honoured), and posts the response at passkey sign-in.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { nextSource } from "../accounts.js";
import type { SoftwareAuthenticator, AssertionJSON, Bend } from "../authenticator.js";
import { CONTRACT, type Browser } from "../pages.js";
import { planSpread } from "../passkey-plan.js";
import { uniq } from "./approval-support.js";
import { auditReader } from "./audit-read.js";
import { fixtureSanity } from "./leak.js";
import { answer, strangerAuthenticator } from "./passkey-support.js";
import { lateAlerts } from "./support.js";
import type { World } from "./world.js";

const pwOf = (u: string): string => `${u}-conformance-pw`;
const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;

export function passkeySignInCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const { mark, since } = auditReader(a);
  const jump = async (seconds: number): Promise<void> => {
    await a.setClock(new Date(a.serverNow().getTime() + seconds * 1000));
    w.forget();
  };
  /** The alerts raised so far (the integrity alert table the server writes, content-free). */
  const alerts = async (): Promise<number> => Number((await a.sql("item", "select coalesce(sum(occurrences), 0) from integrity_alerts")).trim());
  /** A credential the server does not hold: an authenticator that registered it for itself and never bound it. */
  const stranger = (): SoftwareAuthenticator => strangerAuthenticator(acc.origin);
  /** The id of the credential of the person that is bound: the first one the harness made (a later one may have been removed again by an earlier case). */
  const credentialOf = (user: string): string => {
    const c = acc.holder(user).authenticator?.credentials()[0];
    if (!c) throw new Error(`${user} has no credential`);
    return c.id;
  };
  /** frank's passkey, named explicitly: with no `allowCredentials` at passkey sign-in the authenticator would answer with its newest credential. */
  const frank = (bend: Bend = {}): Bend => ({ credentialId: credentialOf("frank"), ...bend });
  const freshSource = (): { source: string; browser: () => Browser } => {
    const source = nextSource();
    return { source, browser: () => acc.browserFrom(source) };
  };
  const postAt = async (b: Browser, assertion: AssertionJSON, purpose = "passkey"): Promise<{ status: number; text: string; signedIn: boolean }> => {
    const csrf = await acc.csrfOf(b, "/signin");
    const r = await b.postJson(CONTRACT.webauthnVerify, { purpose, response: assertion }, csrf);
    return { status: r.status, text: r.text, signedIn: r.status < 400 && (await acc.signedIn(b)) };
  };
  /** The response to an assertion by a credential the server does not hold, in a fresh attempt from a fresh source: what every other failure must equal. */
  const unknownAnswer = async (): Promise<string> => answer(await acc.signInWithPasskey({ as: stranger() }));
  /** A scratch account with a TOTP factor and one passkey (its own handle), standing in for frank where a run disables or throttles it. */
  const scratch = async (prefix: string): Promise<{ user: string; handle: string }> => {
    const user = uniq(prefix);
    await a.addUser({ username: user, password: pwOf(user), groups: ["G-fin"] });
    const s = (await acc.pageSession(user)).browser;
    await acc.enrolTotp(s, user);
    await acc.stepUpTotp(s, user);
    expect((await acc.enrolPasskey(s, user)).status, "the scratch account bound a passkey").toBe(200);
    await acc.settle(user);
    return { user, handle: await w.handle(user) };
  };
  /** carol's own passkey (TC-AUTH-040 setup): bound once, so that her user ID can be read. */
  const carolUserId = async (): Promise<Buffer> => {
    if ((acc.holder("carol").authenticator?.credentials().length ?? 0) === 0) {
      const c = (await acc.pageSession("carol")).browser;
      await acc.stepUpTotp(c, "carol");
      expect((await acc.enrolPasskey(c, "carol")).status, "carol binds a passkey of her own").toBe(200);
    }
    return (acc.holder("carol").authenticator?.credentials()[0] as NonNullable<ReturnType<SoftwareAuthenticator["credentials"]>[number]>).userId;
  };
  const via = (from: string): Record<string, string> => ({ "x-forwarded-for": from });
  /** A wrong password for the person from a source of its own (the per-source throttle must not end the run), then the wait out. */
  const wrongPasswords = async (user: string, n: number, waitAfter: boolean, longest: number): Promise<void> => {
    for (let i = 0; i < n; i++) {
      await acc.signIn(user, { password: `wrong-${String(i)}-${uniq("p")}`, factor: "none", headers: via(nextSource()) });
      if (waitAfter) await jump(longest + 1);
    }
  };

  describe("TC-AUTH passkey sign-in without an account name", () => {
    // These runs test waits and counts themselves: the driver must not wait out a refused attempt between sign-ins.
    beforeEach(() => {
      acc.waitsOut = false;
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
      acc.waitsOut = true;
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-AUTH-040 passkey sign-in without a password: a correct assertion with user verification signs frank in, with no name and no password", async () => {
      // REQ-SEC-074 item 8, REQ-SEC-017 item 1 (the passkey sign-in is the one sign-in that needs no password)
      const r = await acc.signInWithPasskey({ as: "frank", bend: frank() });
      expect(r.attempt.optionsStatus, "the options are issued with no account name").toBe(200);
      expect(r.refused, "control: frank's correct assertion").toBe(false);
      expect(r.signedIn, "issues a page session").toBe(true);
      expect(await acc.signedIn(r.browser), "the page session works").toBe(true);
    });

    it("TC-AUTH-042 (d) passkey sign-in without a password: frank signs in with his passkey and user verification; the same with the flag clear is refused", async () => {
      // REQ-SEC-017, 074 item 8
      const ok = await acc.signInWithPasskey({ as: "frank", bend: frank() });
      expect(ok.signedIn, "frank signs in with his passkey and user verification").toBe(true);
      const bad = await acc.signInWithPasskey({ as: "frank", bend: frank({ uv: false }) });
      expect(bad.refused, "the user verified flag clear is refused").toBe(true);
      expect(await acc.signedIn(bad.browser), "and creates no session").toBe(false);
    });

    it("TC-AUTH-040 (a) to (c) at passkey sign-in: flag clear, another origin, another relying party ID", async () => {
      // REQ-SEC-074 items 1 and 3, 8
      const pub = new URL(acc.origin);
      const port = Number(pub.port || (pub.protocol === "https:" ? 443 : 80));
      const bends: [string, Bend][] = [
        ["(a) user verified flag clear", { uv: false }],
        ["(b) another port", { origin: `${pub.protocol}//${pub.hostname}:${String(port + 1)}` }],
        ["(b) another host", { origin: "http://example.test" }],
        ["(c) another relying party ID", { rpId: "example.test" }],
      ];
      expect((await acc.signInWithPasskey({ as: "frank", bend: frank() })).signedIn, "control: frank's correct assertion at passkey sign-in signs him in, so a refusal below is a refusal of the bend").toBe(true);
      for (const [label, bend] of bends) {
        const r = await acc.signInWithPasskey({ as: "frank", bend: frank(bend) });
        expect(r.refused, `${label} at passkey sign-in is refused`).toBe(true);
        expect(await acc.signedIn(r.browser), `${label} at passkey sign-in creates no session`).toBe(false);
      }
    });

    it("TC-AUTH-040 (e) at passkey sign-in: an expired challenge, another browser's challenge and a step-up challenge are refused", { timeout: 300_000 }, async () => {
      // REQ-SEC-074 item 2 (the challenge is bound to its attempt and its purpose, works once, expires after 5 minutes)
      const lim = await a.limits();
      const holder = acc.holder("frank").authenticator as SoftwareAuthenticator;
      const assertFor = (options: { challenge: string; rpId: string }): AssertionJSON => holder.assert({ challenge: options.challenge, rpId: options.rpId, allowCredentials: [] }, frank());
      // expired
      const old = await acc.passkeyAttempt();
      expect(old.optionsStatus, "control: the options are issued").toBe(200);
      await jump(lim.challengeSeconds + 1);
      expect((await acc.passkeyAssert(old, { as: "frank", bend: frank() })).refused, "a response to a challenge more than 5 minutes old").toBe(true);
      // issued to another browser: the options of one attempt, the response posted from another browser
      const first = await acc.passkeyAttempt();
      const crossed = await postAt(acc.newBrowser(), assertFor(first.options));
      expect(crossed.signedIn, "a challenge issued to another sign-in attempt").toBe(false);
      expect(crossed.status >= 400, `and answered with a refusal (${String(crossed.status)})`).toBe(true);
      // a step-up challenge of a page session of frank's, posted at passkey sign-in
      const s = (await acc.pageSession("frank")).browser;
      const stepUp = await acc.ceremonyOptions(s, "stepup");
      expect(stepUp.status, "control: the step-up options are issued").toBe(200);
      const wrongPurpose = await postAt(acc.newBrowser(), assertFor(stepUp.options));
      expect(wrongPurpose.signedIn, "a step-up challenge at passkey sign-in").toBe(false);
      expect(wrongPurpose.status >= 400).toBe(true);
      // control: a response to a live challenge still signs frank in
      expect((await acc.signInWithPasskey({ as: "frank", bend: frank() })).signedIn, "control: a response to a live challenge").toBe(true);
    });

    it("TC-AUTH-040 (f) at passkey sign-in: frank's passkey answering carol's challenge fails, with and without carol's allowCredentials honoured", async () => {
      // REQ-SEC-074 items 5 and 8 (see the interpretation at the top of this file)
      expect((await acc.signInWithPasskey({ as: "frank", bend: frank() })).signedIn, "control: frank's correct assertion at passkey sign-in signs him in, so a refusal below is a refusal of the bend").toBe(true);
      await carolUserId();
      const carolSession = (await acc.pageSession("carol")).browser;
      const carolsOptions = await acc.ceremonyOptions(carolSession, "stepup");
      expect((carolsOptions.options.allowCredentials ?? []).length, "carol's challenge lists her own passkey").toBeGreaterThan(0);
      const unknown = await unknownAnswer();
      for (const ignore of [false, true]) {
        const b = acc.newBrowser();
        const r = await acc.passkeyAssert({ browser: b, optionsStatus: 200, options: carolsOptions.options, text: "" }, { as: "frank", bend: frank(ignore ? { ignoreAllowCredentials: true } : {}) });
        expect(r.refused, `carol's challenge at passkey sign-in, allowCredentials ${ignore ? "ignored" : "honoured"}`).toBe(true);
        expect(await acc.signedIn(b), "no session for carol or frank").toBe(false);
        // An authenticator that declines to answer (the honoured list) sends nothing to compare.
        if (r.status !== 0) expect(answer(r), "the response equals the response for an unknown credential").toBe(unknown);
      }
    });

    it("TC-AUTH-040 (j) at passkey sign-in: while the account is disabled its correct assertion gets the response for an unknown credential", async () => {
      // REQ-SEC-074 items 5 and 8, REQ-SEC-016 (a scratch account stands in for frank)
      const { user } = await scratch("psj");
      const before = await acc.signInWithPasskey({ as: user });
      expect(before.signedIn, "control: before the account is disabled the passkey signs the account in").toBe(true);
      await a.disableUser(user);
      const disabled = await acc.signInWithPasskey({ as: user });
      expect(disabled.refused, "the correct assertion of a disabled account is refused").toBe(true);
      expect(await acc.signedIn(disabled.browser), "and creates no session").toBe(false);
      expect(answer(disabled), "its response equals the response for an unknown credential").toBe(await unknownAnswer());
    });

    it("TC-AUTH-040 (k) the user handle: a missing one, and carol's with frank's valid assertion, are answered as an unknown credential with no integrity alert", async () => {
      // REQ-SEC-074 items 6 and 8 (the user handle is not signed: a failed check, no alert)
      const carolsId = await carolUserId();
      const alertsBefore = await alerts();
      const unknown = await unknownAnswer();
      for (const [label, bend] of [["no user handle", { userHandle: "omit" as const }], ["carol's user.id as the user handle", { userHandle: carolsId }]] as const) {
        const r = await acc.signInWithPasskey({ as: "frank", bend: frank(bend) });
        expect(r.refused, `${label} is refused`).toBe(true);
        expect(await acc.signedIn(r.browser), `${label}: no session`).toBe(false);
        expect(answer(r), `${label}: the response equals the response for an unknown credential`).toBe(unknown);
      }
      expect(await lateAlerts(alerts), "no content-free integrity alert is raised").toBe(alertsBefore);
      expect((await acc.signInWithPasskey({ as: "frank", bend: frank() })).signedIn, "control: frank's own handle signs him in").toBe(true);
    });

    it("TC-AUTH-040 (l) equal counting at passkey sign-in: A failed assertions in one attempt, and S from one source, refuse the final correct assertion; one fewer does not", { timeout: 900_000 }, async () => {
      // REQ-SEC-074 item 8, REQ-SEC-075 item 3: every failure (an unknown credential, a known one with a wrong signature) counts the same on the attempt and the source
      const declared = (await a.limits()).passkeySignIn;
      expect(declared, "the server declares A, S and its bound on open attempts for passkey sign-in in /__test/limits (passkeySignIn)").toBeDefined();
      const { A, S, openAttempts } = declared as NonNullable<typeof declared>;
      expect(A, "test values with A at most S").toBeLessThanOrEqual(S);
      expect(A, "and A of at least 1").toBeGreaterThanOrEqual(1);
      const m = await mark();
      type Final = Awaited<ReturnType<typeof acc.passkeyAssert>>;
      // The two kinds of failed assertion: by a credential the server does not hold, and by frank's credential with a wrong signature.
      const failing = (kind: "unknown" | "wrong-signature"): { as: string | SoftwareAuthenticator; bend: Bend } => (kind === "unknown" ? { as: stranger(), bend: {} } : { as: "frank", bend: frank({ corruptSignature: true }) });
      // S1 and S2: `failures` failed assertions in one attempt, then frank's correct assertion in the same attempt.
      const oneAttempt = async (kind: "unknown" | "wrong-signature", failures: number): Promise<Final> => {
        const attempt = await acc.passkeyAttempt({ browser: freshSource().browser() });
        for (let i = 0; i < failures; i++) expect((await acc.passkeyAssert(attempt, failing(kind))).refused, `failure ${String(i + 1)} of ${String(failures)} is refused`).toBe(true);
        return acc.passkeyAssert(attempt, { as: "frank", bend: frank() });
      };
      // S3 and S4: `total` failed assertions over attempts of at most A - 1 each (where A is 1, one each, every one in a fresh attempt), from one source, then frank's correct assertion in a fresh attempt.
      const spread = async (kind: "unknown" | "wrong-signature", total: number): Promise<Final> => {
        const src = freshSource();
        for (const failures of planSpread({ S: total, A, ...(openAttempts === undefined ? {} : { openBound: openAttempts }) })) {
          const attempt = await acc.passkeyAttempt({ browser: src.browser() });
          for (let i = 0; i < failures; i++) expect((await acc.passkeyAssert(attempt, failing(kind))).refused, "a failure inside an attempt is refused").toBe(true);
        }
        return acc.passkeyAssert(await acc.passkeyAttempt({ browser: src.browser() }), { as: "frank", bend: frank() });
      };
      const full = [await oneAttempt("unknown", A), await oneAttempt("wrong-signature", A), await spread("unknown", S), await spread("wrong-signature", S)];
      for (const [i, r] of full.entries()) expect(r.refused, `S${String(i + 1)}: the final correct assertion is refused`).toBe(true);
      expect(answer(full[0] as Final), "the responses from S1 and S2 are equal").toBe(answer(full[1] as Final));
      expect(answer(full[2] as Final), "the responses from S3 and S4 are equal").toBe(answer(full[3] as Final));
      const fewer = [await oneAttempt("unknown", A - 1), await oneAttempt("wrong-signature", A - 1), await spread("unknown", S - 1), await spread("wrong-signature", S - 1)];
      for (const [i, r] of fewer.entries()) expect(r.signedIn, `S${String(i + 1)} with one failed assertion fewer: the final correct assertion is accepted`).toBe(true);
      expect((await since(m)).filter((r) => r.action === "account.password_disable"), "no account.password_disable record is written").toEqual([]);
      const password = await acc.signIn("frank");
      expect(await acc.signedIn(password.browser), "frank's password sign-in is not disabled").toBe(true);
    });

    it("TC-AUTH-039 (e) passkeys are never disabled at passkey sign-in: 100 failed assertions naming frank's credential, then his correct one is accepted", { timeout: 900_000 }, async () => {
      // REQ-SEC-075 item 3 (failures count on the attempt and the source only; each batch is a source of its own, below the source limit, so no wait applies)
      const declared = (await a.limits()).passkeySignIn;
      const perAttempt = Math.max(1, (declared?.A ?? 3) - 1);
      const bends: Bend[] = [frank({ corruptSignature: true }), frank({ type: "webauthn.create" })];
      let posted = 0;
      while (posted < 100) {
        const attempt = await acc.passkeyAttempt({ browser: freshSource().browser() });
        for (let i = 0; i < perAttempt && posted < 100; i++, posted++) expect((await acc.passkeyAssert(attempt, { as: "frank", bend: bends[posted % 2] as Bend })).refused, `passkey sign-in attempt ${String(posted + 1)} is refused`).toBe(true);
      }
      await jump((await a.limits()).longestWaitSeconds + 1);
      const ok = await acc.signInWithPasskey({ as: "frank", bend: frank() });
      expect(ok.signedIn, "frank's correct assertion at passkey sign-in is still accepted").toBe(true);
    });

    it("TC-AUTH-039 (f) at passkey sign-in a failed assertion against a known credential gets the response of an unknown credential", async () => {
      // REQ-SEC-074 item 8, REQ-SEC-075 item 3: equal as compared in TC-AUTH-030 (e)
      const unknown = await unknownAnswer();
      const kinds: [string, Bend][] = [["a wrong signature", frank({ corruptSignature: true })], ["the flag clear", frank({ uv: false })], ["another relying party ID", frank({ rpId: "example.test" })]];
      expect((await acc.signInWithPasskey({ as: "frank", bend: frank() })).signedIn, "control: frank's correct assertion at passkey sign-in signs him in, so a refusal below is a refusal of the bend").toBe(true);
      for (const [label, bend] of kinds) {
        const r = await acc.signInWithPasskey({ as: "frank", bend });
        expect(r.refused, `${label} is refused`).toBe(true);
        expect(answer(r), `${label}: the response equals the response for an unknown credential`).toBe(unknown);
      }
    });

    it("TC-AUTH-039 (j1) a code wait never refuses a passkey: during a code wait the correct assertion at passkey sign-in is accepted and the TOTP factor stays", { timeout: 600_000 }, async () => {
      // REQ-SEC-075 items 2 and 3 (a scratch account stands in for frank)
      const lim = await a.limits();
      const f = lim.factor ?? lim;
      const { user } = await scratch("psw");
      for (let i = 0; i < f.N; i++) {
        const half = await acc.signIn(user, { factor: "none" });
        expect(half.askedForCode, "the password step asks for the code").toBe(true);
        await half.browser.submit(half.page, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: String(100000 + i) });
      }
      const during = await acc.signInWithPasskey({ as: user });
      expect(during.signedIn, "during the wait the correct assertion at passkey sign-in is accepted: a page session is issued").toBe(true);
      await jump(f.longestWaitSeconds + 1);
      await acc.settle(user);
      const withCode = await acc.signIn(user);
      expect(await acc.signedIn(withCode.browser), "the TOTP factor was not disabled: the password and a correct code sign the account in").toBe(true);
    });

    it("TC-AUTH-030 (d) a passkey sign-in neither resets the password count nor ends it: after L - 1 wrong passwords, a passkey sign-in and one more, password sign-in is disabled", { timeout: 900_000 }, async () => {
      // REQ-SEC-062 item 3, REQ-SEC-074 item 8 (a scratch account stands in for frank)
      const lim = await a.limits();
      const { user, handle } = await scratch("psd");
      const m = await mark();
      await wrongPasswords(user, lim.L - 1, true, lim.longestWaitSeconds);
      const through = await acc.signInWithPasskey({ as: user });
      expect(through.signedIn, "the passkey sign-in issues a page session").toBe(true);
      await wrongPasswords(user, 1, true, lim.longestWaitSeconds);
      const refused = await acc.signIn(user, { factor: "none", headers: via(nextSource()) });
      expect(await acc.signedIn(refused.browser), "after every wait has passed the correct password is refused").toBe(false);
      const recs = (await since(m)).filter((r) => r.action === "account.password_disable" && r.refs.some(([t, id]) => t === "person" && id === handle));
      expect(recs, "export holds an account.password_disable record: the passkey sign-in did not reset the count").toHaveLength(1);
    });

    it("TC-AUTH-030 (j) a passkey sign-in after a re-enable does not end the longest waits", { timeout: 900_000 }, async () => {
      // REQ-SEC-062 item 3, REQ-SEC-074 item 8 (operator command as the re-enable path; a scratch account stands in for frank)
      const lim = await a.limits();
      expect(lim.firstWaitSeconds, "test values: the first wait is under half of the longest wait").toBeLessThan(lim.longestWaitSeconds / 2);
      const { user } = await scratch("psl");
      await wrongPasswords(user, lim.L, true, lim.longestWaitSeconds);
      const r = await a.operator("reenable", ["--user", user]);
      expect(r.code, `the operator re-enables password sign-in: ${r.stderr.slice(0, 160)}`).toBe(0);
      expect((await acc.signInWithPasskey({ as: user })).signedIn, "the passkey sign-in after the re-enable and before the wrong password").toBe(true);
      await wrongPasswords(user, 1, false, lim.longestWaitSeconds);
      await jump(Math.floor(lim.longestWaitSeconds / 2));
      const half = await acc.signIn(user, { factor: "none", headers: via(nextSource()) });
      expect(half.askedForCode, "at half the longest wait the correct password is refused: no code step is reached").toBe(false);
      await jump(Math.ceil(lim.longestWaitSeconds / 2) + 1);
      const full = await acc.signIn(user, { factor: "none", headers: via(nextSource()) });
      expect(full.askedForCode, "at the longest wait the correct password is accepted: the next step asks for the code").toBe(true);
    });

    it("TC-AUTH-030 (g) the notice of an operator re-enable is shown at the account's passkey sign-in, stays until she dismisses it, and another admin cannot dismiss it", { timeout: 900_000 }, async () => {
      // REQ-SEC-062 item 4, REQ-SEC-074 item 8 (no out-of-band channel configured: the mail sink clause of TC-AUTH-030 (g) is not built here)
      const lim = await a.limits();
      const { user, handle } = await scratch("psg");
      await wrongPasswords(user, lim.L, true, lim.longestWaitSeconds);
      expect((await a.operator("reenable", ["--user", user])).code, "the operator re-enables password sign-in").toBe(0);
      const first = await acc.signInWithPasskey({ as: user });
      expect(first.signedIn, "the passkey sign-in issues a page session").toBe(true);
      const page = await first.browser.get("/notices");
      expect(page.status === 200 && page.url.pathname === "/notices", `the sign-in shows the notices page (it ended on ${page.url.pathname}, status ${String(page.status)})`).toBe(true);
      expect(page.text, "the notice names the re-enable of password sign-in").toMatch(/re-?enabled|enabled again|turned (back )?on/i);
      for (const l of page.links()) expect(/token|code=|reset|confirm/i.test(l.href), `the notice carries no link that acts on the account (${l.href})`).toBe(false);
      const id = (await a.sql("item", `select id from notices where person_handle = ${lit(handle)} and dismissed_at is null order by created_at desc limit 1`)).trim();
      expect(id, "control: the account has an unread notice").toMatch(/^[0-9a-f-]{36}$/);
      // it stays until she dismisses it: a second passkey sign-in shows it again
      const again = await acc.signInWithPasskey({ as: user });
      expect((await again.browser.get("/notices")).text, "the next passkey sign-in shows it again").toMatch(/re-?enabled|enabled again|turned (back )?on/i);
      const dave = (await acc.pageSession("dave")).browser;
      const home = await dave.get("/account/password");
      const field = home.forms().flatMap((f) => f.fields).find(([, v]) => v === home.csrf())?.[0] ?? "csrf";
      const out = await dave.postForm(`/notices/${id}/dismiss`, [[field, home.csrf() ?? ""], ["return_to", "/"]]);
      expect(out.status, "dave's dismissal of her notice is refused").toBeGreaterThanOrEqual(400);
      expect(Number((await a.sql("item", `select count(*) from notices where id = ${lit(id)} and dismissed_at is null`)).trim()), "her notice is still unread").toBe(1);
    });
  });
}
