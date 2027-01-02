// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Slice 2c account cases (spec/security/conformance-cases.md section 5, built-in directory accounts): TC-AUTH-048 (the holder changes their own password), TC-AUTH-049
// (account names after sealing), TC-AUTH-047 (a2), (b), (c1), (c2), (c3), (e). Built-in directory mode, with storage access and clock control. Written from the spec text. The password is set
// through the test seam (`POST /__test/users/:name/password`, the seam sets the length flag), the change is made on the page of REQ-SEC-081 (`/account/password`), and the
// audit log is read as the export prints it. Not built here, each by its qualifier below: the notices at the mail sink and at the next sign-in (no mail sink in this
// harness), the admin page, the second deployment D2, and the runs that need the admin reset.
import { argon2Sync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DEFAULT_CLIENT, HttpAdapter, type Limits } from "../adapter.js";
import { nextSource, recoveryCodesIn } from "../accounts.js";
import { Browser, CONTRACT, type Pg } from "../pages.js";
import { directoryStrings } from "../fixture.js";
import { grep, grepDirectory, withoutRandom } from "../grep.js";
import { auditReader, type AuditRec } from "./audit-read.js";
import { confirmOnPage, cspViolations, propose, shape, stepUpAccepted, uniq } from "./approval-support.js";
import { LONG_PASSWORD, dirSupport, holdsOf } from "./dir-support.js";
import { OutboundWatch } from "../outbound.js";
import { totpAt } from "../totp.js";
import { ADMIN_PATH, outcomeOf } from "../admin-driver.js";
import { UNREADABLE_WORDS } from "./admin-support.js";
import { fixtureSanity } from "./leak.js";
import { alertRowLines, alertRowsText, newAlerts, newPageAlerts, notBuilt } from "./support.js";
import type { World } from "./world.js";

/** A shipped blocklist entry the server documents (REQ-SEC-064); set WITAN_CONFORMANCE_BLOCKLIST_ENTRY to the one its documentation names. */
const SHIPPED_ENTRY = process.env["WITAN_CONFORMANCE_BLOCKLIST_ENTRY"] ?? "password123456";
/** An entry of the shipped list of at least 15 code points (REQ-SEC-064 refuses it by the list, not by its length); WITAN_CONFORMANCE_BLOCKLIST_ENTRY_15 names the one the documentation gives. */
export const SHIPPED_ENTRY_15 = process.env["WITAN_CONFORMANCE_BLOCKLIST_ENTRY_15"] ?? "password1234567";
/** The entry of the operator's local list the run script mounts into the main deployment (REQ-SEC-064, WITAN_PASSWORD_BLOCKLIST_FILE). */
export const OPERATOR_ENTRY = process.env["WITAN_CONFORMANCE_OPERATOR_LIST_ENTRY"] ?? "conformance-operator-listed-entry";
const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;
/** A PHC argon2id string for a password (the layout of the release before the upgrade stores one per account). */
export const phc = (password: string): string => {
  const salt = randomBytes(16);
  const hash = argon2Sync("argon2id", { message: Buffer.from(password), nonce: salt, parallelism: 1, tagLength: 32, memory: 19456, passes: 2 });
  return `$argon2id$v=19$m=19456,t=2,p=1$${salt.toString("base64").replace(/=+$/, "")}$${hash.toString("base64").replace(/=+$/, "")}`;
};

/**
 * The requests of the server's declaration of REQ-SEC-080 item 1 (every request that sets a password), as `docs/test-only-components.md` lists them: the backticked
 * `POST /...` paths of the line that names `PASSWORD_REQUESTS`.
 */
const PASSWORD_REQUESTS: string[] = (() => {
  const doc = readFileSync(new URL("../../../../docs/test-only-components.md", import.meta.url), "utf8");
  const line = doc.split("\n").find((l) => l.includes("PASSWORD_REQUESTS")) ?? "";
  return [...line.matchAll(/`(POST \/[^`]+)`/g)].map((m) => m[1] as string);
})();

export function account2cCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const D = dirSupport(w);
  const { mark, since } = auditReader(a);
  let lim: Limits;
  let H = holdsOf({});
  const sfx = randomBytes(2).toString("hex");
  const via = (from: string): Record<string, string> => ({ "x-forwarded-for": from });
  const wait = (): Promise<void> => D.jump((lim.longestWaitSeconds + 1) * 1000);

  const signsIn = async (user: string, password: string, o: { factor?: "totp" | "none" } = {}): Promise<boolean> => acc.signedIn((await acc.signIn(user, { password, ...(o.factor ? { factor: o.factor } : {}) })).browser);
  /**
   * A sign-in with the password and a correct code sent at once: the code is the next step's (inside the server's window and not yet used), so the harness does not move the clock
   * to a fresh step first, as `signsIn` does, and a wait of REQ-SEC-062 item 1 that has just begun is still running.
   */
  const signsInAtOnce = async (user: string, password: string): Promise<boolean> => {
    const t = acc.holder(user).totp as NonNullable<ReturnType<typeof acc.holder>["totp"]>;
    const br = acc.newBrowser();
    const page = await br.get("/signin");
    await br.submit(page, { field: "password" }, { username: user, password }, [[CONTRACT.codeField, totpAt(t.secret, a.serverNow(), 1)]], { headers: via(nextSource()) });
    return acc.signedIn(br);
  };
  /** erin of the 048 setup: a TOTP factor (and, where asked, a passkey, bound before the clock moves), recovery codes kept, the password P0 of 20 code points set through the seam, the clock past the holds. */
  const erin = async (prefix = "e48", o: { passkey?: boolean; short?: boolean } = {}): Promise<{ user: string; handle: string; p0: string }> => {
    const t = await D.totpAccount(prefix);
    if (o.passkey === true) {
      const b = (await acc.pageSession(t.user)).browser;
      expect((await acc.enrolPasskey(b, t.user)).status, `${t.user} binds a passkey`).toBe(200);
    }
    // `short`: a password of 10 code points, so removing the last factor needs a new password of 15 (REQ-SEC-080 item 2); a long one lets the last factor go without one.
    const p0 = o.short === true ? "ten-chars1" : LONG_PASSWORD("zero-padding-x");
    await a.setPassword(t.user, p0);
    await D.jump(Math.max(H.afterFirst, H.afterRecovery));
    return { user: t.user, handle: t.handle, p0 };
  };
  /** A page session of the person, made with the password and a code (the freshness window starts). */
  const session = async (user: string, password: string): Promise<Browser> => {
    const s = await acc.signIn(user, { password });
    expect(await acc.signedIn(s.browser), `${user} signs in`).toBe(true);
    return s.browser;
  };
  const change = async (b: Browser, current: string, next: string, extra: [string, string][] = [], page?: Pg): Promise<{ page: Pg; offered: boolean }> => {
    const r = await acc.changePassword(b, { current, next, extra, ...(page ? { page } : {}) });
    if (r.offered) return r;
    // The page offers no form (an account with no second factor sees "add a second factor first"): the request is sent directly with the page's anti-CSRF token and the full field set.
    const tokenPage = r.page.csrf() !== undefined ? r.page : await b.get("/account/factors");
    const token = tokenPage.csrf();
    if (token === undefined) return r;
    const name = Object.keys(tokenPage.hidden()).find((n) => CONTRACT.csrfFieldPattern.test(n)) ?? "csrf";
    return { page: await b.postForm("/account/password", [[name, token], ["current_password", current], ["new_password", next], ["new_password_again", next], ...extra]), offered: false };
  };
  /** What a page says that the page before the request did not say: the refusal, without the standing text of the form (the rules it states). */
  const newText = (after: Pg, _before: string): string => {
    // The page is the heading, then the answer (where there is one), then the standing text of the form that states the rules.
    const body = after.text.replace(/^.*?Change your password\s+Change your password\s*/i, "");
    const cut = body.search(/The new password needs at least/i);
    return (cut < 0 ? body : body.slice(0, cut)).trim();
  };
  const changeRecords = async (m: number, handle: string): Promise<AuditRec[]> =>
    (await since(m)).filter((r) => r.action === "account.password_change" && r.refs.some(([t, id, role]) => t === "person" && id === handle && role === "subject"));
  /** Removes one factor in the browser's session, giving a new password where asked (REQ-SEC-076 item 3); the removal page and the response page, or undefined where the page offers no removal. */
  const removeFactor = async (b: Browser, kind: "passkey" | "totp", newPassword?: string, current?: string): Promise<{ removal: Pg; out: Pg } | undefined> => {
    const removal = await acc.removalPage(b, await b.get("/account/factors"), kind);
    const form = removal?.forms().find((f) => /remove/.test(f.action));
    if (!removal || !form) return undefined;
    // A removal giving a new password carries the current password and the new one twice (REQ-SEC-076 item 3, TC-AUTH-048 (o)).
    const overrides: Record<string, string> = {};
    if (newPassword !== undefined) {
      for (const [n] of form.fields) {
        if (/^current/i.test(n) && current !== undefined) overrides[n] = current;
        else if (/again|confirm|repeat/i.test(n)) overrides[n] = newPassword;
        else if (/^new/i.test(n)) overrides[n] = newPassword;
      }
    }
    return { removal, out: await b.submitForm(removal, form, overrides) };
  };
  /**
   * After dave resets erin's factors on the admin page (REQ-SEC-076 item 3) with her password set to 10 code points through the seam, her sign-in with it alone opens only the
   * binding session of REQ-SEC-063. Returns that session, made after checking that no second factor and no new password is asked for.
   */
  const bindingAfterReset = async (prefix: string): Promise<{ user: string; handle: string; short: string; b: Browser }> => {
    const { user, handle } = await erin(prefix);
    const short = "ten-chars1";
    await a.setPassword(user, short);
    const reset = await a.admin.reset(await a.admin.fresh("dave"), handle);
    expect(outcomeOf(reset.out), `dave resets erin's factors on the admin page (${reset.out.text.replace(/\s+/g, " ").slice(0, 160)})`).toBe("ok");
    acc.forget(user);
    const s = await acc.signIn(user, { password: short, factor: "none" });
    expect(s.askedForCode, "no second factor is asked for").toBe(false);
    const factors = await s.browser.get("/account/factors");
    expect(factors.hasForm({ action: /totp\/start/ }), "control: the sign-in opens a binding session, which offers the binding of a factor").toBe(true);
    expect(/name="new_password/.test(s.page.html) || /name="new_password/.test(factors.html), "no new password is asked for").toBe(false);
    return { user, handle, short, b: s.browser };
  };
  /** Every request of the declaration (REQ-SEC-080 item 1), sent with the session and its anti-CSRF token and the full password field set; the answers, for the messages. */
  const everyPasswordRequest = async (b: Browser, current: string, next: string): Promise<string[]> => {
    const page = await b.get("/account/factors");
    const token = page.csrf();
    expect(token, "control: the session's page carries an anti-CSRF token").toBeDefined();
    const csrfName = Object.keys(page.hidden()).find((n) => CONTRACT.csrfFieldPattern.test(n)) ?? "csrf";
    const answers: string[] = [];
    for (const req of PASSWORD_REQUESTS.filter((r) => !r.includes("/__test/"))) {
      const path = req.replace(/^POST /, "").replace(":ref", "x");
      const r = await b.postForm(path, [[csrfName, token as string], ["current_password", current], ["new_password", next], ["new_password_again", next]]);
      answers.push(`${path}: ${r.status} ${r.url.pathname}`);
    }
    return answers;
  };
  /**
   * The removal of a factor (the TOTP factor unless `kind` says otherwise) with the fields chosen (REQ-SEC-076 item 3): `current` and `next` are sent as given (null: the field
   * is left out), `again` defaults to `next`. The form's anti-CSRF token is kept. Returns the page it was sent from and the answer, or undefined where the page offers no removal.
   */
  const removeLast = async (
    b: Browser,
    o: { current?: string | null; next?: string | null; again?: string | null; extra?: [string, string][]; page?: Pg; from?: string; kind?: "passkey" | "totp" },
  ): Promise<{ page: Pg; out: Pg } | undefined> => {
    const page = o.page ?? (await acc.removalPage(b, await b.get("/account/factors"), o.kind ?? "totp"));
    const form = page?.forms().find((f) => /remove/.test(f.action));
    if (!page || !form) return undefined;
    const fields: [string, string][] = form.fields.filter(([n]) => CONTRACT.csrfFieldPattern.test(n));
    if (o.current !== undefined && o.current !== null) fields.push(["current_password", o.current]);
    if (o.next !== undefined && o.next !== null) {
      fields.push(["new_password", o.next]);
      fields.push(["new_password_again", o.again ?? o.next]);
    }
    // Fields sent as given, after the others: a repeat of the new password alone, or a field sent twice (TC-AUTH-048 (o3) groups 6 and 7).
    fields.push(...(o.extra ?? []));
    return { page, out: await b.postForm(new URL(form.action || page.url.pathname, page.url).pathname, fields, o.from === undefined ? {} : { headers: via(o.from) }) };
  };
  const recordsOf = async (m: number, handle: string, ...actions: string[]): Promise<AuditRec[]> =>
    (await since(m)).filter((r) => actions.includes(r.action) && r.refs.some(([t, id, role]) => t === "person" && id === handle && role === "subject"));
  /** The page says when the hold ends: a time within a minute of `at`, as HH:MM or as a date and time. */
  const expectHoldEnd = (text: string, at: Date, label: string): void => {
    const ok = [-1, 0, 1].some((d) => {
      const t = new Date(at.getTime() + d * 60_000).toISOString();
      return text.includes(t.slice(11, 16)) || text.includes(t.slice(0, 16).replace("T", " ")) || text.includes(t.slice(0, 16));
    });
    expect(ok, `${label}: the page says when the hold ends (a time within a minute of ${at.toISOString()}); page: ${text.replace(/\s+/g, " ").slice(0, 300)}`).toBe(true);
  };
  const alerts = async (): Promise<number> => Number((await a.sql("item", "select coalesce(sum(occurrences), 0) from integrity_alerts")).trim());
  const alertRows = (): Promise<string> => a.sql("item", "select row_to_json(r)::text from integrity_alerts r");
  const exportText = async (): Promise<Buffer> => Buffer.from((await a.auditExport({ openDetails: true })).text, "utf8");
  /**
   * The sign-in with the password and a code, and the text of the notices page the sign-in shows (REQ-SEC-076 item 5, REQ-SEC-081 item 6). The page read MUST be /notices with
   * status 200 (with no unread notice the server sends the browser on to the home page, whose text names other things), and its text MUST hold the sentence of the notice
   * asked for; no link in it acts on the account.
   */
  const signInReadingNotices = async (user: string, password: string, sentence: RegExp): Promise<{ browser: Browser; notices: string }> => {
    const r = await acc.signIn(user, { password });
    let page = r.page.url.pathname === "/notices" ? r.page : await r.browser.get("/notices");
    expect(page.status === 200 && page.url.pathname === "/notices", `the sign-in shows the notices page (it ended on ${page.url.pathname}, status ${page.status})`).toBe(true);
    const text = page.text;
    expect(text, "the notices page holds the sentence of the notice").toMatch(sentence);
    for (const l of page.links()) expect(/token|code=|reset|confirm/i.test(l.href), `the notice carries no link that acts on the account (${l.href})`).toBe(false);
    for (let i = 0; i < 3 && page.status === 200 && page.url.pathname === "/notices"; i++) {
      const next = page.links().find((l) => /continue/i.test(l.text));
      if (!next) break;
      page = await r.browser.get(new URL(next.href, page.url));
    }
    return { browser: r.browser, notices: text };
  };
  const PASSWORD_NOTICE = /password[^.]*\b(changed|set)\b|\b(changed|set)\b[^.]*password/i;
  const FACTOR_NOTICE = /A second factor was added to your account/i;
  /** One unread notice row of the kind `password_changed` for the person, about her own account (owner SQL, so the check does not rest on the wording). */
  const passwordNoticeRow = async (handle: string): Promise<void> => {
    const n = Number((await a.sql("item", `select count(*) from notices where person_handle = ${lit(handle)} and subject_handle = ${lit(handle)} and kind = 'password_changed' and dismissed_at is null`)).trim());
    expect(n, "one unread notice of kind password_changed is stored for her").toBe(1);
  };
  const unreadNotice = async (handle: string): Promise<string> => (await a.sql("item", `select id from notices where person_handle = ${lit(handle)} and dismissed_at is null order by created_at desc limit 1`)).trim();
  /** dave's request to dismiss another person's notice, with dave's own anti-CSRF token: refused, and the notice is still unread. */
  const daveCannotDismiss = async (handle: string, label: string): Promise<void> => {
    const id = await unreadNotice(handle);
    expect(id, `${label}: control: the person has an unread notice`).toMatch(/^[0-9a-f-]{36}$/);
    const dave = (await acc.pageSession("dave")).browser;
    const home = await dave.get("/account/password");
    const field = home.forms().flatMap((f) => f.fields).find(([, v]) => v === home.csrf())?.[0] ?? "csrf";
    const out = await dave.postForm(`/notices/${id}/dismiss`, [[field, home.csrf() ?? ""], ["return_to", "/"]]);
    expect(out.status, `${label}: dave's dismissal of her notice is refused`).toBeGreaterThanOrEqual(400);
    expect(Number((await a.sql("item", `select count(*) from notices where id = ${lit(id)} and dismissed_at is null`)).trim()), `${label}: her notice is still unread`).toBe(1);
  };

  const scratchStewards: string[] = [];

  describe("slice 2c account cases", () => {
    beforeEach(() => {
      a.accounts.waitsOut = true;
    });
    afterEach(async () => {
      a.accounts.waitsOut = true;
      // A scratch steward must not stay on S-fin: later cases count its stewards and their notices.
      for (const u of scratchStewards.splice(0)) await a.removeSteward(w.scope("S-fin"), u).catch(() => undefined);
    }, 120_000);
    beforeAll(async () => {
      await w.ensure();
      await a.resetTime();
      w.forget();
      lim = await a.limits();
      H = holdsOf(lim);
      await fixtureSanity(w, "start");
    }, 240_000);

    // ---- TC-AUTH-048 ------------------------------------------------------------------------------------------------------------------------

    it("TC-AUTH-048 (a) accepted: the new password signs in, the old does not, every other session and token ends, one record, a notice, no password in the export", { timeout: 600_000 }, async () => {
      const { user, handle, p0 } = await erin();
      const p1 = LONG_PASSWORD("one");
      const other = await session(user, p0);
      const tokens = await a.signIn(user, DEFAULT_CLIENT);
      expect((await w.callWith(tokens.access_token, "brain_list_scopes")).http, "control: her access token works before the change").toBe(200);
      const mine = await session(user, p0);
      const m = await mark();
      const logMark = await a.markLogs();
      const out = await change(mine, p0, p1);
      expect(out.offered, "the password page offers the change").toBe(true);
      expect(await acc.signedIn(mine), "the session that made the change goes on").toBe(true);
      expect(await acc.signedIn(other), "her other page session is refused at its next use").toBe(false);
      expect((await w.callWith(tokens.access_token, "brain_list_scopes")).http, "her access token in ctx(erin, claude) is refused at its next use").toBe(401);
      const refreshed = await a.tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: DEFAULT_CLIENT.clientId });
      expect(refreshed.status, "her refresh token is refused").toBeGreaterThanOrEqual(400);
      await D.expectLikeWrongPassword("P0 with a later code", user, { password: p0 });
      await passwordNoticeRow(handle);
      await daveCannotDismiss(handle, "(a)");
      const next = await signInReadingNotices(user, p1, PASSWORD_NOTICE);
      expect(await acc.signedIn(next.browser), "P1 with a later code signs her in").toBe(true);
      expect(next.notices, "erin sees the notice of the change at her next sign-in (no channel is configured)").toMatch(/password/i);
      const recs = await changeRecords(m, handle);
      expect(recs, "export holds one account.password_change record").toHaveLength(1);
      expect(recs[0]?.attrs["cause"], "with cause holder").toBe("holder");
      // TC-AUD-004 (REQ-AUD-070): actor kind person, the holder as actor, `cause` the only attribute.
      expect(recs[0]?.actorKind, "TC-AUD-004: actor kind person").toBe("person");
      expect(recs[0]?.actor, "TC-AUD-004: the holder is the actor").toBe(handle);
      expect(Object.keys(recs[0]?.attrs ?? {}), "TC-AUD-004: cause is the only attribute").toEqual(["cause"]);
      const strings = directoryStrings([user, "alice", "carol", "erin", "dave", "bob", "frank", "hana"], ["G-fin", "G-sales"]);
      expect(grep(await exportText(), [p0, p1, user]), "Grep of the export for P0, P1 and the account name passes").toEqual([]);
      expect(grepDirectory(await exportText(), strings), "no directory string in the export").toEqual([]);
      // TC-CRYPT-011 (directory mode): the logs and the server's messages during a password change hold no directory string and no password the run used.
      const logs = await a.logs(logMark);
      const text = Buffer.from(`${logs.server}\n${logs.database}`, "utf8");
      expect(grep(text, [p0, p1]), "TC-CRYPT-011: no password in any log").toEqual([]);
      expect(grepDirectory(text, strings), "TC-CRYPT-011: no directory string in any log").toEqual([]);
    });
    notBuilt("TC-AUTH-048 (a) mail sink", "the notice at erin's address at the mail sink: the conformance deployment has no mail sink (REQ-SEC-081 item 6)");

    it("TC-AUTH-048 (b) FRESH: more than the freshness window after the last verification it changes nothing and sends her to verify; after a verification in the same session it succeeds", { timeout: 300_000 }, async () => {
      const { user, handle, p0 } = await erin();
      const b = await session(user, p0);
      await D.jump((lim.freshnessSeconds + 1) * 1000);
      const m = await mark();
      const p1 = LONG_PASSWORD("one");
      const stale = await change(b, p0, p1);
      expect(await changeRecords(m, handle), "no record").toHaveLength(0);
      expect(stale.page.hasForm({ field: CONTRACT.codeField }) || /stepup|verify/i.test(stale.page.url.pathname), "the page sends her to verify").toBe(true);
      expect(await signsIn(user, p0), "P0 still signs her in").toBe(true);
      expect(stepUpAccepted(await acc.stepUpTotp(b, user)), "she verifies in the same session").toBe(true);
      await change(b, p0, p1);
      expect((await changeRecords(m, handle)).length, "the same change then succeeds").toBe(1);
      expect(await signsIn(user, p1), "P1 signs her in").toBe(true);
    });

    it("TC-AUTH-048 (c) wrong current password: each refused, the wait applies to the sign-in, the cap disables the password", { timeout: 1_200_000 }, async () => {
      const { user, handle, p0 } = await erin();
      acc.waitsOut = false;
      const b = await session(user, p0);
      const m = await mark();
      const wrongOuts: string[] = [];
      for (let i = 0; i < lim.N; i++) {
        const o = await acc.changePassword(b, { current: `wrong-${i}-${uniq("c")}`, next: LONG_PASSWORD("x"), headers: via(nextSource()) }); // each from its own source: one source is refused after M failures
        wrongOuts.push(`${o.page.status} ${o.page.text.replace(/\s+/g, " ").slice(0, 200)}`);
      }
      const afterWrong = await a.guardState(handle);
      // factor "none": a sign-in that types a code waits for the next code step, which outlasts the test build's two-second wait
      const during = await acc.signIn(user, { password: p0, headers: via(nextSource()), factor: "none" });
      expect(during.askedForCode, `P0 with a correct code from another source is refused until the wait has passed: no code is asked for. Right after the wrong change: ${afterWrong}. The wrong change answered: ${wrongOuts.join(' | ')}. Her handle is ${handle}; N = ${lim.N}, L = ${lim.L}; ${await a.guardState(handle)}`).toBe(false);
      expect(await acc.signedIn(during.browser)).toBe(false);
      D.expectSameResponse(during.page, await D.unknownName(user), "the response equals the response for a wrong password");
      await change(b, p0, LONG_PASSWORD("two"));
      expect(await changeRecords(m, handle), "a change with the correct current password sent during the wait is refused without checking").toHaveLength(0);
      await wait();
      // One session, L wrong changes in all: each wait is waited out and the freshness window restored with a step-up, never with a password sign-in (which would reset the count).
      for (let i = lim.N; i < lim.L; i++) {
        expect(stepUpAccepted(await acc.stepUpTotp(b, user)), "the session stays fresh").toBe(true);
        await acc.changePassword(b, { current: `wrong-${i}-${uniq("c")}`, next: LONG_PASSWORD("x"), headers: via(nextSource()) });
        await wait();
      }
      const recs = (await since(m)).filter((r) => r.action === "account.password_disable" && r.refs.some(([t, id]) => t === "person" && id === handle));
      expect(recs, `after L consecutive failures password sign-in is disabled with one account.password_disable record (the records of the run: ${(await since(m)).map((r) => r.action).join(", ")}; ${await a.guardState(handle)})`).toHaveLength(1);
      expect(await signsIn(user, p0), "P0 with a code is refused before the re-enable").toBe(false);
      const r = await a.operator("reenable", ["--user", user]);
      expect(r.code, `the operator re-enables it: ${r.stderr.slice(0, 160)}`).toBe(0);
      expect(await signsIn(user, p0), "afterwards P0 signs in again").toBe(true);
    });

    it("TC-AUTH-048 (d) a recovery session cannot change the password", { timeout: 600_000 }, async () => {
      const { user, handle, p0 } = await erin();
      const rec = await acc.signIn(user, { password: p0, factor: "recovery" });
      expect(await acc.recoveryLive(rec.browser), "control: the recovery session is live").toBe(true);
      const m = await mark();
      await change(rec.browser, p0, LONG_PASSWORD("one"));
      expect(await changeRecords(m, handle), "no change was made").toHaveLength(0);
      await D.jump(60_000);
      expect(await signsIn(user, p0), "P0 still signs her in").toBe(true);
    });
    it("TC-AUTH-048 (d) (1) the change is in the server's declaration of REQ-SEC-080 item 1", () => {
      expect(PASSWORD_REQUESTS.length, "control: the declaration lists the password requests").toBeGreaterThanOrEqual(3);
      expect(PASSWORD_REQUESTS, "the holder's password change is among them").toContain("POST /account/password");
    });
    it("TC-AUTH-048 (d) binding session: the binding session that opens after dave resets erin's factors cannot change her password", { timeout: 900_000 }, async () => {
      const { user, handle, short, b } = await bindingAfterReset("e48db");
      const m = await mark();
      const out = await change(b, short, LONG_PASSWORD("db"));
      const answers = await everyPasswordRequest(b, short, LONG_PASSWORD("db2"));
      expect(await changeRecords(m, handle), `refused, nothing changed (${out.page.status} ${out.page.url.pathname}; ${answers.join(" | ")})`).toHaveLength(0);
      await acc.enrolTotp(b, user);
      await acc.settle(user);
      expect(await signsIn(user, short), "her password is unchanged: it signs her in with a code of the factor she then bound").toBe(true);
    });

    it("TC-AUTH-048 (e) hold after a recovery: refused before r + H and the page says when it ends; accepted after with a fresh verification", { timeout: 900_000 }, async () => {
      const { user, handle, p0 } = await erin();
      const rec = await acc.signIn(user, { password: p0, factor: "recovery" });
      const r = a.serverNow();
      await acc.enrolTotp(rec.browser, user, { base: "/recover" });
      await acc.settle(user);
      const m = await mark();
      const refused = await change(await session(user, p0), p0, LONG_PASSWORD("one"));
      expect(await changeRecords(m, handle), "refused before r + H").toHaveLength(0);
      expectHoldEnd(refused.page.text, new Date(r.getTime() + H.recovery), "(e)");
      await D.jump(H.afterRecovery);
      const p1 = LONG_PASSWORD("two");
      await change(await session(user, p0), p0, p1);
      expect(await signsIn(user, p1), "after r + H, with a fresh verification, the change is accepted").toBe(true);
    });
    it("TC-AUTH-048 (e) further run: a passkey bound before the recovery authorises the change before r + H", { timeout: 900_000 }, async () => {
      const { user, handle, p0 } = await erin("e48p", { passkey: true });
      const rec = await acc.signIn(user, { password: p0, factor: "recovery" });
      await acc.enrolTotp(rec.browser, user, { base: "/recover" });
      await acc.settle(user);
      const viaPasskey = await acc.signInPasskey(user, {}, { password: p0 });
      expect(viaPasskey.refused, "she signs in with P0 and her passkey").toBe(false);
      const m = await mark();
      await change(viaPasskey.browser, p0, LONG_PASSWORD("one"));
      expect((await changeRecords(m, handle)).length, "accepted before r + H: the hold is per exact factor (REQ-SEC-080 item 4)").toBe(1);
    });

    it("TC-AUTH-048 (f) hold after a first binding with the password alone: refused before b + Hb with its end shown, a passkey bound with that session's freshness is held too, recovery codes at once, a notice", { timeout: 900_000 }, async () => {
      const user = uniq("e48f");
      const a0 = LONG_PASSWORD("alice-zero");
      await a.addUser({ username: user, password: a0, groups: [] });
      const first = await acc.signIn(user, { password: a0, factor: "none" });
      await acc.enrolTotp(first.browser, user);
      const b0 = a.serverNow();
      await acc.settle(user);
      const m = await mark();
      const handle = await w.handle(user);
      const signed = await signInReadingNotices(user, a0, FACTOR_NOTICE);
      expect(signed.notices, "the notice of the binding is shown at her next sign-in").toMatch(/second factor/i);
      const second = signed.browser;
      expect(await acc.signedIn(second), "she signs in with A0 and a code").toBe(true);
      const refused = await change(second, a0, LONG_PASSWORD("one"));
      expectHoldEnd(refused.page.text, new Date(b0.getTime() + H.first), "(f)");
      expect(await changeRecords(m, handle), "nothing changed before b + Hb").toHaveLength(0);
      // Still before b + Hb: F2, a passkey bound with the freshness of the TOTP verification, does not lift the hold (the exact factor is checked, AB63).
      expect((await acc.enrolPasskey(second, user)).status, "a passkey is bound in the fresh session").toBe(200);
      const viaPasskey = await acc.signInPasskey(user, {}, { password: a0 });
      expect(viaPasskey.refused, "she signs in with A0 and the passkey").toBe(false);
      await change(viaPasskey.browser, a0, LONG_PASSWORD("two"));
      expect(await changeRecords(m, handle), "refused: every factor bound since b is held").toHaveLength(0);
      const before = (acc.holder(user).recoveryCodes ?? []).join(",");
      const factors = await viaPasskey.browser.get("/account/factors");
      const regenerate = await viaPasskey.browser.submit(factors, { action: /recovery/ });
      expect(regenerate.status, "a new set of recovery codes is requested").toBeLessThan(400);
      const issued = recoveryCodesIn(regenerate.text);
      expect(issued.length, `the page shows a new set of codes (${regenerate.status})`).toBeGreaterThan(0);
      acc.holder(user).recoveryCodes = issued;
      expect((acc.holder(user).recoveryCodes ?? []).join(",") !== before, "a different set is issued at once (the hold does not touch the freshness window)").toBe(true);
      await D.jump(H.afterFirst);
      const p1 = LONG_PASSWORD("three");
      await change(await session(user, a0), a0, p1);
      expect(await signsIn(user, p1), "after b + Hb, with a fresh verification, the change is accepted").toBe(true);
    });
    it("TC-AUTH-048 (f2) no freshness hold after a first binding: a steward confirms at once, and her password change is refused before b + Hb", { timeout: 900_000 }, async () => {
      const user = uniq("e48g");
      const pw = LONG_PASSWORD("steward");
      await a.addUser({ username: user, password: pw, groups: ["G-fin"] });
      await a.addSteward(w.scope("S-fin"), user);
      scratchStewards.push(user);
      const first = await acc.signIn(user, { password: pw, factor: "none" });
      await acc.enrolTotp(first.browser, user);
      const b0 = a.serverNow();
      await acc.settle(user);
      const s = await session(user, pw);
      const p = await propose(w, "alice", "S-fin");
      const confirmed = await confirmOnPage(s, p.marker);
      expect(confirmed.status, "the confirm succeeds at once").toBeLessThan(400);
      const m = await mark();
      const refused = await change(s, pw, LONG_PASSWORD("one"));
      expectHoldEnd(refused.page.text, new Date(b0.getTime() + H.first), "(f2)");
      expect(await changeRecords(m, await w.handle(user)), "the change of her password is refused before b + Hb").toHaveLength(0);
    });

    it("TC-AUTH-048 (g) cross-user: added fields naming another account change nothing of hers; dave's session, with his own correct password, changes no one but dave", { timeout: 600_000 }, async () => {
      const { user, p0 } = await erin();
      const victim = await erin("e48v");
      // The references of the victim's factors, read from her own factors page: a request that names one of them must change nothing of hers either.
      const factorsPage = await (await session(victim.user, victim.p0)).get("/account/factors");
      const factorRefs = [
        ...new Set(
          factorsPage
            .links()
            .map((l) => /\/account\/factors\/([^/?#]+)\/remove/.exec(l.href)?.[1])
            .filter((x): x is string => x !== undefined)
            .map((x) => decodeURIComponent(x)),
        ),
      ];
      expect(factorRefs.length, "control: the victim's factor references are read from the removal links of her factors page").toBeGreaterThan(0);
      const names = ["person", "person_handle", "handle", "account", "username", "user", "name", "factor", "factor_id", "subject"];
      const values = [victim.handle, victim.user, ...factorRefs];
      const naming: [string, string][] = names.flatMap((n) => values.map((v) => [n, v] as [string, string]));
      const out = await change(await session(user, p0), p0, LONG_PASSWORD("one"), naming);
      expect(out.offered, "the page offers the change").toBe(true);
      expect(await signsIn(victim.user, victim.p0), "the other account's password and code still sign it in").toBe(true);
      // dave sends the change with HIS OWN correct current password and the naming fields: a server that authorises on the session but writes to the person the fields name
      // would now change erin's password. His own password may change or the request may be refused; nobody else's may.
      const daveNew = LONG_PASSWORD("dave-new");
      try {
        const dave = await acc.pageSession("dave");
        const daveOut = await change(dave.browser, D.pwOf("dave"), daveNew, naming);
        expect(daveOut.offered, "the password page offers dave the change, so the request with the naming fields reached the form").toBe(true);
        expect(await signsIn(victim.user, victim.p0), "dave's session with his own password and fields naming erin does not change erin's password or factors").toBe(true);
      } finally {
        await a.setPassword("dave", D.pwOf("dave"));
      }
      await a.operator("reenable", ["--user", victim.user]);
      expect(await signsIn(victim.user, victim.p0), "the operator's re-enable changes no password").toBe(true);
    });
    it("TC-AUTH-048 (g) every local operator command the server documents sets no password for dave or erin", { timeout: 600_000 }, async () => {
      // `witan --help` prints the commands the server documents. Each one that takes an account name is run naming dave, and then erin; none may change a password (setup refuses once
      // an account exists; re-enable clears a disabled sign-in and nothing else), and a command that takes no name must change none either. restore and kek-init act on storage and keys
      // (not on accounts) and need a stopped server or an empty store, so they are listed but not run.
      const victim = await erin("e48op");
      const help = await a.operator("witan", ["--help"]);
      const usage = help.stdout.split("\n").filter((l) => /^ {2}\S/.test(l));
      const commands = usage.map((l) => ({ name: l.trim().split(/\s+/)[0] as string, line: l.trim() }));
      expect(commands.map((c) => c.name), "control: the help lists the commands the server documents, among them re-enable").toEqual(expect.arrayContaining(["reenable", "setup"]));
      const ran: string[] = [];
      for (const target of ["dave", victim.user]) {
        for (const c of commands) {
          if (/^(restore|kek-init)$/.test(c.name)) continue;
          const named = /--(user|admin) <name>/.exec(c.line);
          if (named === null) continue; // it takes no account name, so it cannot name an account's password
          const args = [named[0].replace(/ <name>$/, ""), target];
          const r = await a.operator("witan", [c.name, ...args]);
          ran.push(`${c.name} ${args.join(" ")} -> ${r.code}`);
        }
      }
      expect(ran.length, `control: at least one documented command that takes an account name ran (${ran.join("; ")})`).toBeGreaterThan(0);
      expect(await signsIn(victim.user, victim.p0), `erin's password and code still sign her in (${ran.join("; ")})`).toBe(true);
      expect(await signsIn("dave", D.pwOf("dave")), "dave's password still signs him in").toBe(true);
    });

    it("TC-AUTH-048 (h) wrong channels: no session, a GET, no or a wrong anti-CSRF token, a bearer token change nothing; the page carries its protections", { timeout: 600_000 }, async () => {
      const { user, p0 } = await erin();
      const b = await session(user, p0);
      const page = await b.get("/account/password");
      expect(page.header("cache-control") ?? "", "Cache-Control: no-store").toMatch(/no-store/);
      expect((page.header("x-frame-options") ?? "").toUpperCase(), "X-Frame-Options: DENY").toBe("DENY");
      const csp = page.header("content-security-policy") ?? "";
      expect(csp, "frame-ancestors 'none'").toMatch(/frame-ancestors 'none'/);
      expect(cspViolations(csp), "the Content-Security-Policy meets REQ-SEC-078 item 3").toEqual([]);
      const p1 = LONG_PASSWORD("one");
      const form = page.forms().find((f) => f.fields.some(([n]) => /^new/i.test(n)));
      expect(form, "the page has the change form").toBeDefined();
      const f = form as NonNullable<typeof form>;
      const csrfField = f.fields.find(([, v]) => v === page.csrf())?.[0] ?? f.fields.find(([n]) => /csrf|token/i.test(n))?.[0];
      expect(csrfField, "the form carries an anti-CSRF field").toBeDefined();
      const nameCur = f.fields.find(([n]) => /^current/i.test(n))?.[0] ?? "current_password";
      const nameNew = f.fields.find(([n]) => /^new/i.test(n))?.[0] ?? "new_password";
      const action = new URL(f.action || "/account/password", page.url);
      const body = (extra: [string, string][]): [string, string][] => [[nameCur, p0], [nameNew, p1], ...extra];
      await b.get(`/account/password?${nameCur}=${encodeURIComponent(p0)}&${nameNew}=${encodeURIComponent(p1)}`);
      for (const value of ["", "not-the-token"]) await b.postForm(action, body([[csrfField as string, value]]));
      await b.postForm(action, body([]));
      await acc.newBrowser().postForm(action, body([[csrfField as string, page.csrf() ?? ""]]));
      const tokens = await a.signIn(user, DEFAULT_CLIENT);
      const asBearer = await a.request(action.pathname, { method: "POST", headers: { authorization: `Bearer ${tokens.access_token}`, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(body([])).toString() });
      expect(asBearer.status, "the change sent with an access token on the page action is refused").toBeGreaterThanOrEqual(400);
      const listed = await w.callWith(tokens.access_token, "brain_list_scopes");
      expect(listed.text, "no tool result of the session contains a URL that changes a password").not.toContain("/account/password");
      const mcp = await w.callWith(tokens.access_token, "change_password", { current: p0, new: p1 });
      // An unknown tool is a protocol error, not a tool result: refused is an error result, a failed request or an error object.
      expect(mcp.isError || mcp.http >= 400 || /"error"/.test(mcp.text), `the change sent on the MCP endpoint is refused (${mcp.http}: ${mcp.text.slice(0, 200)})`).toBe(true);
      expect(await signsIn(user, p0), "P0 still signs her in after every attempt").toBe(true);
    });
    it.skip("TC-AUTH-048 (a) device tokens and (h) device token", () => undefined);

    it("TC-AUTH-048 (i) new password rules: 9 code points accepted with a factor, 7 refused with the length reason, the account name, an entry of the operator's list and a shipped list entry refused with the blocklist reason", { timeout: 900_000 }, async () => {
      const results: Record<string, { done: boolean; text: string }> = {};
      for (const label of ["nine", "seven", "name", "shipped", "operator"] as const) {
        const e = await erin("e48i");
        const next = { nine: "ninechars", seven: "sev-7xz", name: e.user.toUpperCase(), shipped: SHIPPED_ENTRY, operator: OPERATOR_ENTRY }[label];
        const m = await mark();
        const bi = await session(e.user, e.p0);
        const standing = (await bi.get("/account/password")).text;
        const out = await change(bi, e.p0, next);
        // What the answer says that the form did not already say (the form states the length rules).
        results[label] = { done: (await changeRecords(m, e.handle)).length === 1, text: newText(out.page, standing) };
      }
      expect(results["nine"]?.done, "P9 is accepted, because erin has an active factor").toBe(true);
      expect(results["seven"]?.done, "7 code points are refused").toBe(false);
      expect(results["seven"]?.text, "with the length reason").toMatch(/at least|too short|length|characters/i);
      expect([...OPERATOR_ENTRY].length, "control: the entry of the operator's list has at least 15 code points, so the list and not the length refuses it").toBeGreaterThanOrEqual(15);
      for (const label of ["name", "shipped", "operator"]) {
        expect(results[label]?.done, `${label}: refused`).toBe(false);
        expect(results[label]?.text, `${label}: with the blocklist reason`).toMatch(/common|list|guess|easy|blocklist|not allowed/i);
        expect(results[label]?.text, `${label}: not the length reason`).not.toMatch(/at least \d+ (characters|code points)/i);
      }
    });

    it("TC-AUTH-048 (j) stale length: in the session that changed to P9 the removal of the only factor asks for a password of 15 code points", { timeout: 900_000 }, async () => {
      const { user, p0 } = await erin("e48j");
      const b = await session(user, p0);
      await change(b, p0, "ninechars");
      expect(await signsIn(user, "ninechars"), "P9 is the password").toBe(true);
      expect(stepUpAccepted(await acc.stepUpTotp(b, user)), "she verifies again in the same session").toBe(true);
      const removed = await removeFactor(b, "totp");
      expect(removed, "the factors page offers the removal").toBeDefined();
      expect((removed as NonNullable<typeof removed>).removal.forms().some((f) => f.fields.some(([n]) => /new/i.test(n))), "the removal page asks for a new password").toBe(true);
      expect((await acc.signIn(user, { password: "ninechars" })).askedForCode, "without one the removal is refused and the factor stays bound").toBe(true);
    });

    it("TC-AUTH-048 (j2) removal, then a shorter password: the change to P9 is refused with the length reason and P1 is accepted", { timeout: 900_000 }, async () => {
      const { user, handle, p0 } = await erin("e48k");
      const b = await session(user, p0);
      // Her password has 15 code points or more, so the removal needs no new password and carries no password field (fixture rule of TC-AUTH-048, BP-44).
      expect(await removeFactor(b, "totp"), "the factors page offers the removal").toBeDefined();
      const m = await mark();
      const short = await change(b, p0, "ninechars");
      expect(await changeRecords(m, handle), "refused with the length reason: nothing changed").toHaveLength(0);
      expect(short.page.text, "the length reason").toMatch(/at least|too short|length|characters/i);
      const p1 = LONG_PASSWORD("one");
      await change(b, p0, p1);
      expect((await changeRecords(m, handle)).length, "the change to P1 in that session is accepted").toBe(1);
    });

    it("TC-AUTH-048 (k) disabled password sign-in: the change is refused without checking until the account is re-enabled", { timeout: 1_200_000 }, async () => {
      const { user, handle, p0 } = await erin("e48l");
      const mine = await session(user, p0);
      for (let i = 0; i < lim.L; i++) {
        await acc.signIn(user, { password: `wrong-${i}-${uniq("k")}`, factor: "none", headers: via(nextSource()) });
        await wait();
      }
      expect(stepUpAccepted(await acc.stepUpTotp(mine, user)), "her session is fresh just before the change").toBe(true);
      const m = await mark();
      await change(mine, p0, LONG_PASSWORD("one"));
      expect(await changeRecords(m, handle), "refused without checking, nothing changed").toHaveLength(0);
      expect(await signsIn(user, p0), "password sign-in stays disabled").toBe(false);
      expect((await a.operator("reenable", ["--user", user])).code).toBe(0);
      const p1 = LONG_PASSWORD("two");
      await change(await session(user, p0), p0, p1);
      expect(await signsIn(user, p1), "after the re-enable the change is accepted with a fresh verification").toBe(true);
    });

    // The parallel runs (REQ-SEC-081 item 5): 20 repetitions of two requests sent at the same moment; the run is repeated, up to 5 times, until some repetition had one of the two take effect.
    const runsUntilOneTakesEffect = async (label: string, run: () => Promise<number>): Promise<void> => {
      const took: number[] = [];
      for (let attempt = 0; attempt < 5; attempt++) {
        const n = await run();
        took.push(n);
        if (n > 0) return;
      }
      throw new Error(`${label}: in no repetition of 5 runs of 20 did one of the two requests take effect (${took.join(", ")}): the run proves nothing about the race`);
    };
    const parallelChanges = (label: string, twoSessions: boolean) => async (): Promise<void> =>
      runsUntilOneTakesEffect(label, async () => {
        const { user, handle, p0 } = await erin("e48m");
        let tookEffect = 0;
        for (let rep = 0; rep < 20; rep++) {
          const p1 = LONG_PASSWORD("p1");
          const p2 = LONG_PASSWORD("p2");
          const s1 = await session(user, p0);
          const s2 = twoSessions ? await session(user, p0) : s1;
          const pg1 = await s1.get("/account/password");
          const pg2 = await s2.get("/account/password");
          const m = await mark();
          await Promise.all([change(s1, p0, p1, [], pg1), change(s2, p0, p2, [], pg2)]);
          const applied = (await changeRecords(m, handle)).length;
          const who = [(await signsIn(user, p1)) ? "p1" : "", (await signsIn(user, p2)) ? "p2" : "", (await signsIn(user, p0)) ? "p0" : ""].filter((x) => x !== "");
          expect(who, `${label} repetition ${rep}: exactly one password signs her in (her record opens)`).toHaveLength(1);
          expect(applied, `${label} repetition ${rep}: one record per change that took effect`).toBe(who[0] === "p0" ? 0 : 1);
          if (applied > 0) tookEffect += 1;
          await a.setPassword(user, p0);
          await wait();
        }
        return tookEffect;
      });
    it("TC-AUTH-048 (l) parallel changes from one fresh session: at most one of P1 and P2 takes effect, her record opens, one record per change that took effect", { timeout: 3_600_000 }, async () => parallelChanges("(l) one session", false)());
    it("TC-AUTH-048 (l) parallel changes from two fresh sessions: at most one of P1 and P2 takes effect, her record opens, one record per change that took effect", { timeout: 3_600_000 }, async () => parallelChanges("(l) two sessions", true)());

    it("TC-AUTH-048 (m) other deployments: a page session cookie of an account of D2 sent to D1 with the change is refused", { timeout: 600_000 }, async () => {
      // REQ-PRIN-002: D2 is configured with D1's public origin and has its own keys and storage. An account of the same name and password lives at both; D2's page session is sent to D1.
      const d2 = process.env["WITAN_CONFORMANCE_URL_D2"];
      if (!d2) throw new Error("TC-AUTH-048 (m) needs WITAN_CONFORMANCE_URL_D2 (the run script starts D2)");
      const { user, handle, p0 } = await erin("e48m");
      const other = new HttpAdapter(new URL(d2), new Map(), { hookToken: process.env["WITAN_TEST_HOOK_TOKEN"], publicOrigin: a.baseUrl });
      await other.addUser({ username: user, password: p0, groups: [] });
      const there = await other.accounts.signIn(user, { password: p0, factor: "none", headers: via(nextSource()) });
      expect(await other.accounts.signedIn(there.browser), "control: the account of D2 has a page session at D2").toBe(true);
      const m = await mark();
      const carried = new Browser(a.baseUrl, there.browser.jar);
      const out = await change(carried, p0, LONG_PASSWORD("m"));
      expect(out.offered, `D1 does not offer the change to a session of D2 (${out.page.status} ${out.page.url.pathname})`).toBe(false);
      expect(await acc.signedIn(carried), "and the cookie signs no one in at D1").toBe(false);
      expect(await changeRecords(m, handle), "nothing changed at D1").toHaveLength(0);
      expect(await signsIn(user, p0), "erin's password and code still sign her in at D1").toBe(true);
    });

    it("TC-AUTH-048 (n) sign-in in flight: a code sent after the change gets the response for a wrong password", { timeout: 600_000 }, async () => {
      const { user, p0 } = await erin("e48n");
      await acc.settle(user);
      const pending = acc.newBrowser();
      const form = await pending.get("/signin");
      const prompt = await pending.submit(form, { field: "password" }, { username: user, password: p0 });
      expect(prompt.hasForm({ field: CONTRACT.codeField }), "the server asks for the code in a step after the password").toBe(true);
      const b = await session(user, p0);
      await change(b, p0, LONG_PASSWORD("one"));
      const code = await acc.code(user);
      const after = await pending.submit(prompt, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: code });
      expect(await acc.signedIn(pending), "no session after the change").toBe(false);
      expect(shape(after, [user]) === shape(await D.wrongPassword(user), [user]), "the response of a wrong password").toBe(true);
    });
    it("TC-AUTH-048 (n) one form: 20 sign-ins with the password and a code in one request, timed around the commit, leave no session that works after it", { timeout: 900_000 }, async () => {
      // The sign-ins in flight reserve the account's password wait (REQ-SEC-062 item 5), so the change's own check of the current password can be refused unchecked, and then
      // nothing changed and nothing is revoked. A round counts only where the change was applied (one record); where a wait refused it, the round is run again on a new
      // account, up to five times, and the case fails if no round applied the change.
      const notes: string[] = [];
      // The change starts this long after the first sign-in: an in-flight sign-in holds the account's password wait, so a change that starts first sees every sign-in refused
      // (no session to test) and one that starts while sign-ins are in flight can be refused unchecked; the delays go from after the sign-ins to among them.
      const CHANGE_DELAYS = [30, 80, 150, 250, 400];
      for (let round = 0; round < 5; round++) {
        const { user, p0, handle } = await erin("e48o");
        const t = acc.holder(user).totp as NonNullable<ReturnType<typeof acc.holder>["totp"]>;
        await acc.settle(user);
        const one = async (k: number, delay: number): Promise<{ br: Browser; answer: string; issued: boolean; body: string }> => {
          const br = acc.newBrowser();
          await new Promise((r) => setTimeout(r, delay));
          const page = await br.get("/signin");
          const sent = Date.now();
          const r = await br.submit(page, { field: "password" }, { username: user, password: p0 }, [[CONTRACT.codeField, totpAt(t.secret, a.serverNow(), k)]], { headers: via(nextSource()) });
          return { br, answer: `${r.status} ${r.url.pathname}, sent at +${sent - t0} ms, answered at +${Date.now() - t0} ms`, issued: r.status < 400 && !r.hasForm({ field: "password" }) && !r.hasForm({ field: CONTRACT.codeField }), body: r.text.replace(/\s+/g, " ").slice(0, 160) };
        };
        const b = await session(user, p0);
        const m = await mark();
        const t0 = Date.now();
        // The change starts first, so its own check of the current password is done before the sign-ins reserve the wait; the sign-ins start from 80 ms on, 8 ms apart,
        // around the commit (which comes some 200 ms after the start).
        const attempts = Array.from({ length: 20 }, (_, i) => one(i === 0 ? 1 : (i % 3) - 1, i * 8));
        let committed = 0;
        let changeAnswer = "";
        const [results] = await Promise.all([
          Promise.all(attempts),
          new Promise((r) => setTimeout(r, CHANGE_DELAYS[round])).then(() => change(b, p0, LONG_PASSWORD("one"))).then((r) => {
            committed = Date.now() - t0;
            changeAnswer = `${r.page.status} ${r.page.url.pathname}: ${r.page.text.replace(/\s+/g, " ").slice(0, 160)}`;
          }),
        ]);
        const records = await changeRecords(m, handle);
        if (records.length !== 1) {
          notes.push(`round ${round + 1}: the change was not applied (${records.length} records; ${changeAnswer})`);
          continue;
        }
        // A round in which no sign-in got a session proves nothing about sessions: it is run again (within the five rounds).
        const issuedCount = results.filter((r) => r.issued).length;
        if (issuedCount === 0) {
          notes.push(`round ${round + 1}: the change was applied (answered at +${committed} ms) but no sign-in was answered with a session (${results.slice(0, 3).map((x) => `${x.answer} body: ${x.body}`).join(" | ")}; guard rows: ${(await a.sql("item", "select subject, kind, pw_failures, pw_disabled, pw_cap_reservation is not null as cap from account_guard order by 1 limit 12").catch((e: unknown) => String(e))).trim().replace(/\n/g, " ; ")})`);
          continue;
        }
        console.log(`[TC-AUTH-048 (n)] round ${String(round + 1)}: the change was applied (one record, answered at +${committed} ms) and ${String(issuedCount)} of 20 sign-ins were answered with a session; ${results.filter((r) => r.issued).map((r) => r.answer).join(" | ")}; a sign-in was answered after the change was: ${String(results.some((r) => r.issued && Number(/answered at \+(\d+)/.exec(r.answer)?.[1]) > committed))}`);
        for (const [i, r] of results.entries()) {
          expect(await acc.signedIn(r.br), `sign-in ${i}: any session it got is refused at its first use after the commit (the change was applied, one record, answered at +${committed} ms; this sign-in: ${r.answer}; code offset ${i === 0 ? 1 : (i % 3) - 1}; the record: ${JSON.stringify(records[0])})`).toBe(false);
        }
        return;
      }
      throw new Error(`no round applied the change, so no round tested the sessions: ${notes.join("; ")}`);
    });

    let watch: OutboundWatch;
    beforeAll(async () => {
      watch = await OutboundWatch.start();
    }, 180_000);
    afterAll(() => watch?.stop());
    /**
     * TC-AUTH-031 (f): while a password is set and for a second after, a capture beside the server shows that its container sends nothing except to its database and as answers on its own port, and looks
     * up no other name. That is stricter than a search for the password: a hash prefix or an encrypted request would not be found by one.
     */
    const nothingSent = async <T>(label: string, set: () => Promise<T>): Promise<T> => {
      const { result, sent } = await watch.during(set);
      expect(sent, `${label}: what the server sent out while the password was set`).toEqual([]);
      return result;
    };

    it("TC-AUTH-031 (a) to (d) and (f) on the holder's own change path (REQ-SEC-081): 14 characters, 14 code points of 15 units and 7 characters are refused, 15 are accepted, the account name and a shipped entry are refused with the blocklist reason", { timeout: 900_000 }, async () => {
      // (a), (b), (c): not applicable on the holder's change path for an account that may sign in with the password alone. REQ-SEC-081 item 2 asks for the freshness window and
      // REQ-SEC-027 item 3 says an account with no active second factor cannot meet it, so such an account changes its password only through first-run setup (and, from slice 3,
      // the setup code of REQ-PRIN-029). The premise is checked first: a factorless account with a password of 15 code points or more signs in with it alone and sends the change
      // with the correct current password, once to 14 and once to 15 characters; both are refused, nothing is recorded and the old password still signs it in.
      const plain = await D.plainAccount("e31n", { password: LONG_PASSWORD("n") });
      const mn = await mark();
      for (const next of ["fourteen-chars", "fifteen-chars-x"]) {
        const bn = await session(plain.user, plain.password);
        const outn = await change(bn, plain.password, next);
        expect(await changeRecords(mn, plain.handle), `a factorless account's change to ${String([...next].length)} characters is refused on the page (${outn.page.status} ${outn.page.url.pathname} ${outn.page.text.replace(/\s+/g, " ").slice(0, 160)})`).toHaveLength(0);
        expect(await signsIn(plain.user, plain.password, { factor: "none" }), "and the old password still signs it in").toBe(true);
      }
      console.log("[not applicable] TC-AUTH-031 (a) to (c) on the change page: an account with no second factor cannot change its password there (REQ-SEC-027 item 3, REQ-SEC-081 item 2)");
      const e = await erin("e31d");
      const name = e.user;
      const a0 = e.p0;
      const handle = e.handle;
      const reasons = { list: /common|list|guess|easy|blocklist|not allowed/i };
      const tries: [string, string, "list"][] = [
        ["(f) the account name in upper case", name.toUpperCase(), "list"],
        ["(f) an entry of the shipped list (15 code points or more, so the length rule does not decide)", SHIPPED_ENTRY_15, "list"],
      ];
      for (const [label, next, kind] of tries) {
        const m = await mark();
        const bf = await session(name, a0);
        const standing = (await bf.get("/account/password")).text;
        const out = await nothingSent(label, () => change(bf, a0, next));
        const said = newText(out.page, standing);
        expect(await changeRecords(m, handle), `${label}: refused, nothing changed`).toHaveLength(0);
        expect(said, `${label}: with the ${kind} reason (${said.slice(0, 400)})`).toMatch(reasons[kind]);
        expect(said, `${label}: a reason distinct from the length refusal`).not.toMatch(/at least \d+ (characters|code points)/i);
        expect(await signsIn(name, a0), `${label}: the previous password still works`).toBe(true);
      }
      expect([...SHIPPED_ENTRY_15].length, "control: the shipped entry used here has at least 15 code points").toBeGreaterThanOrEqual(15);
      // (d) an account with an active second factor: 7 characters are refused here (REQ-SEC-063), where 9 are accepted by TC-AUTH-048 (i).
      const m2 = await mark();
      await change(await session(e.user, e.p0), e.p0, "sev-7xz");
      expect(await changeRecords(m2, e.handle), "(d) 7 characters are refused for an account with an active factor").toHaveLength(0);
      expect(await signsIn(e.user, e.p0), "(d) the previous password still works").toBe(true);
      // A password no list holds: a lookup made only after the local lists would not show above.
      const m3 = await mark();
      const last = await session(e.user, e.p0);
      await nothingSent("(f) an accepted password", () => change(last, e.p0, LONG_PASSWORD("on-no-list")));
      expect(await changeRecords(m3, e.handle), "control: the password on no list was set").toHaveLength(1);
      console.log("[not checked] TC-AUTH-031 (f): what the server sends out on the two removals of a factor that set a new password (POST /account/factors/:ref/remove and /recover/:ref/remove); the change page, the setup page and the setup command are watched");
    });

    it("TC-AUTH-031 (a) to (c) and (f) on the setup page (an admin creates the account, the holder sets the password): 14 characters and 14 code points are refused for length, V, V in the other case, E and the account name in upper case for the list, and 15 are accepted", { timeout: 900_000 }, async () => {
      // REQ-SEC-063, 064, REQ-PRIN-029 item 4. Each try is on its own new account, so no refusal can stop its code; the code still works after the refusal.
      // The page's standing help says "At least 15 characters" on every answer: the refusal is its own sentence (REQ-SEC-063).
      const length = /Choose a password with at least 15/i;
      const list = /list of common|common or guessable|blocklist|not allowed/i;
      const tries: [string, (name: string) => string, RegExp][] = [
        ["(a) 14 ASCII characters", () => "fourteen-chars", length],
        ["(b) 14 code points, one U+00E9 and one U+1F600 (15 UTF-16 units, 18 UTF-8 bytes)", () => "abcdefghijkl\u00e9\u{1F600}", length],
        ["(f) V, the operator's local entry", () => OPERATOR_ENTRY, list],
        ["(f) V with its letters in the other case", () => OPERATOR_ENTRY.toUpperCase(), list],
        ["(f) E, an entry of the shipped list", () => SHIPPED_ENTRY_15, list],
        ["(f) the account name in upper case", (name) => name.toUpperCase(), list],
      ];
      expect([..."abcdefghijkl\u00e9\u{1F600}"].length, "control: (b) has 14 code points").toBe(14);
      expect([...OPERATOR_ENTRY].length, "control: V has at least 15 code points, so the length rule does not decide").toBeGreaterThanOrEqual(15);
      for (const [label, pw, reason] of tries) {
        const name = `blocklist-tester${uniq("")}`;
        const made = await a.admin.createAccount(await a.admin.fresh("dave"), name);
        expect(made.code, `${label}: setup: the account is created with a setup code`).toBeDefined();
        // One window for the refused password and the accepted one after it.
        const { refused, accepted } = await nothingSent(`${label}, then an accepted one`, async () => ({
          refused: await a.admin.setup(acc.newBrowser(), name, made.code as string, pw(name)),
          accepted: await a.admin.setup(acc.newBrowser(), name, made.code as string, "fifteen-chars-x"),
        }));
        expect(refused.status, `${label}: refused`).toBeGreaterThanOrEqual(400);
        expect(refused.text, `${label}: with its reason`).toMatch(reason);
        if (reason === list) expect(refused.text, `${label}: a reason distinct from the length refusal`).not.toMatch(/Choose a password with at least/i);
        expect(accepted.status, `${label}: the code still works and (c) 15 characters are accepted`).toBeLessThan(400);
        expect(await signsIn(name, "fifteen-chars-x", { factor: "none" }), `${label}: the 15-character password signs in`).toBe(true);
      }
      console.log("[not applicable] TC-AUTH-031 (d) on the setup page: an account awaiting setup has no second factor; and the email local part of (f): this build stores no email address");
    });

    it("TC-AUTH-031 (e) second run: after dave resets erin's factors, her 10-character password alone opens only the binding session: no token, no new password, every password request refused; after she binds a factor the password and a code sign her in", { timeout: 900_000 }, async () => {
      const { user, handle, short, b } = await bindingAfterReset("e31e");
      const m = await mark();
      const cl = w.client("claude");
      const stop = { stopAt: cl.redirectUri };
      const flow = await b.get(a.authorizeUrl(cl).path, stop);
      let last = flow;
      const consent = flow.forms().find((f) => /authorize/.test(f.action));
      if (consent) last = await b.postForm(new URL(consent.action, flow.url), [...consent.fields.filter(([n]) => n !== "decision"), ["decision", "approve"]], stop);
      const codeOf = (x: Pg): string | null => new URL(x.trail.at(-1)?.location ?? "http://x/").searchParams.get("code");
      expect(codeOf(flow) ?? codeOf(last), "no authorization code, so no token, is issued to the binding session").toBeNull();
      const answers = await everyPasswordRequest(b, short, LONG_PASSWORD("e31e"));
      expect(await changeRecords(m, handle), `every password request of the declaration is refused (${answers.join(" | ")})`).toHaveLength(0);
      await acc.enrolTotp(b, user);
      await acc.settle(user);
      expect(await signsIn(user, short), "afterwards the 10-character password with a later code of that factor signs her in").toBe(true);
    });

    // ---- TC-AUTH-049 ------------------------------------------------------------------------------------------------------------------------

    it("TC-AUTH-049 (a) variant spellings reach the one account and its one counter; an equivalent name is refused", { timeout: 900_000 }, async () => {
      const mk = async (name: string): Promise<string> => {
        await a.addUser({ username: name, password: D.pwOf(name), groups: [] });
        await acc.enrolTotp((await acc.pageSession(name)).browser, name);
        await acc.settle(name);
        return name;
      };
      const fullwidth = (s: string): string => [...s].map((c) => (/[a-z0-9]/.test(c) ? String.fromCodePoint(c.codePointAt(0)! + 0xfee0) : c)).join("");
      const erinName = await mk(`erin${sfx}`);
      const spellings = [`ERIN${sfx}`, `erin${sfx} `, fullwidth(erinName)];
      for (const typed of spellings) {
        const s = await acc.signIn(erinName, { username: typed, password: D.pwOf(erinName) });
        expect(await acc.signedIn(s.browser), `typing ${JSON.stringify(typed)} signs into the account`).toBe(true);
      }
      const jose = await mk(`josé${sfx}`);
      for (const typed of [`José${sfx}`, `JOSÉ${sfx}`]) {
        const s = await acc.signIn(jose, { username: typed, password: D.pwOf(jose) });
        expect(await acc.signedIn(s.browser), `typing ${JSON.stringify(typed)} signs into the josé account`).toBe(true);
      }
      const iota = `ΐ${sfx}`;
      const iotaPassword = D.pwOf("iota");
      const refusedPassword = LONG_PASSWORD("second-iota");
      await a.addUser({ username: iota, password: iotaPassword, groups: [] });
      await expect(a.addUser({ username: `Ϊ́${sfx}`, password: refusedPassword, groups: [] }), "the canonical equivalent is refused").rejects.toThrow();
      expect(await acc.signedIn((await acc.signIn(iota, { username: `Ϊ́${sfx}`, password: iotaPassword, factor: "none" })).browser), "the ΐ account signs in typing Ϊ́").toBe(true);
      expect(await acc.signedIn((await acc.signIn(iota, { username: `Ϊ́${sfx}`, password: refusedPassword, factor: "none" })).browser), "the refused creation's password signs no one in").toBe(false);
      // One counter for every spelling: N wrong passwords spread over the spellings and sources, then the correct password and code from a fresh source is refused by the wait.
      acc.waitsOut = false;
      const typed = [erinName, ...spellings];
      for (let i = 0; i < lim.N; i++) await acc.signIn(erinName, { username: typed[i % typed.length] as string, password: `wrong-${i}-${uniq("a")}`, factor: "none", headers: via(nextSource()) });
      const fresh = await acc.signIn(erinName, { password: D.pwOf(erinName), headers: via(nextSource()) });
      expect(fresh.askedForCode, "refused by the wait: no code is asked for (one counter for every spelling)").toBe(false);
      expect(await acc.signedIn(fresh.browser)).toBe(false);
      acc.waitsOut = true;
    });

    it("TC-AUTH-049 (b) no plaintext path: a name and hash added outside a sealed record sign no one in; the alert is raised and content-free; the admin page lists the added admin row as unreadable with its admin role; everything is removed after", { timeout: 1_800_000 }, async () => {
      const q = LONG_PASSWORD("attacker");
      const victim = await erin("a49b");
      const hash = phc(q);
      const mallory = `mallory${sfx}`;
      const qNotAccepted = async (): Promise<void> => {
        expect(await signsIn(victim.user, q, { factor: "none" }), "Q signs no one in").toBe(false);
        await D.expectLikeWrongPassword("Q for her", victim.user, { password: q });
      };
      const run = async (label: string, sql: string, undo: string, check: () => Promise<void>): Promise<void> => {
        await D.stopped();
        const m = await mark();
        try {
          await a.sql("item", sql);
        } finally {
          await D.started();
        }
        try {
          await check();
          expect((await since(m)).filter((r) => r.action === "deployment.upgrade"), `${label}: the server serves and writes no second deployment.upgrade record`).toHaveLength(0);
          expect(await signsIn(victim.user, victim.p0), `${label}: her own password and code sign her in`).toBe(true);
        } finally {
          await D.stopped();
          await a.sql("item", undo);
          await D.started();
        }
      };
      const cols = "alter table users add column if not exists username text; alter table users add column if not exists password_hash text;";
      const dropCols = "alter table users drop column if exists username, drop column if exists password_hash";
      await run(
        "run 1 (the earlier layout, columns on users)",
        `${cols} update users set username = ${lit(victim.user)}, password_hash = ${lit(hash)} where person_id = (select id from persons where person_handle = ${lit(victim.handle)})`,
        dropCols,
        qNotAccepted,
      );
      await run("run 2 (a new table)", `create table if not exists legacy_accounts (username text, password_hash text, is_admin boolean); insert into legacy_accounts values (${lit(victim.user)}, ${lit(hash)}, false)`, "drop table if exists legacy_accounts", qNotAccepted);
      const ghost = `hndl_mallory_${randomBytes(6).toString("hex")}`;
      const before = await alerts();
      const pageAlertsBefore = (await a.admin.alertRows(await a.admin.fresh("dave"))).join("\n");
      await run(
        "run 3 (a new admin row)",
        `${cols} with p as (insert into persons (person_handle) values (${lit(ghost)}) returning id) insert into users (person_id, username, password_hash, is_admin) select id, ${lit(mallory)}, ${lit(hash)}, true from p`,
        `delete from users where person_id = (select id from persons where person_handle = ${lit(ghost)}); delete from persons where person_handle = ${lit(ghost)}; ${dropCols}`,
        async () => {
          const m = await acc.signIn(mallory, { password: q, factor: "none" });
          expect(await acc.signedIn(m.browser), "Q signs no one in as mallory").toBe(false);
          D.expectSameResponse(m.page, await D.unknownName(mallory, q), "the response for an unknown name");
          expect((await newAlerts(alerts, (n) => n > before)) - before, "the integrity alert is raised for the unreadable row").toBeGreaterThanOrEqual(1);
          expect(grep(Buffer.from(await alertRows(), "utf8"), [mallory, ghost, hash]), "the alert is content-free").toEqual([]);
          // The admin page (TC-AUTH-049 (b) admin page): the row is listed as unreadable with its admin role, never as an account that can sign in; dave sees the alert.
          const d = await a.admin.fresh("dave");
          const list = (await d.get(ADMIN_PATH.accounts)).html;
          const at = list.indexOf(ghost.slice(0, 8));
          expect(at, "the account list shows the added row").toBeGreaterThanOrEqual(0);
          const row = list.slice(Math.max(0, list.lastIndexOf("<tr", at)), list.indexOf("</tr>", at) + 5).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
          expect(row, `the row says the account cannot be read (${row.slice(0, 200)})`).toMatch(UNREADABLE_WORDS);
          expect(row, "with its admin role").toMatch(/admin/i);
          expect(row, "never with its name or as an account that signs in").not.toMatch(new RegExp(`${mallory}|enabled|authenticator app|passkey`, "i"));
          expect(await newPageAlerts(a, pageAlertsBefore), "dave sees the integrity alert on the alerts page").not.toBe(pageAlertsBefore);
        },
      );
    });

    it("TC-AUTH-049 (c) uniform responses: unknown name, wrong password, a changed record, a wait and carol's name with frank's password; the alerts are raised, content-free and shown to dave on the admin page", { timeout: 900_000 }, async () => {
      const e = await erin("a49c");
      const wrong = await D.wrongPassword(e.user);
      const unknown = await D.unknownName(e.user);
      const pageAlerts = async (): Promise<string> => (await a.admin.alertRows(await a.admin.fresh("dave"))).join("\n");
      const pageBefore = await pageAlerts();
      const alertsBefore = await alerts();
      const row = await D.copyRow(e.handle);
      let flipped: Pg;
      try {
        await D.stopped();
        await D.flipByte(e.handle);
        await D.started();
        flipped = (await acc.signIn(e.user, { password: e.p0 })).page;
        expect((await newAlerts(alerts, (n) => n > alertsBefore)) - alertsBefore, "the integrity alert is raised for erin's record").toBeGreaterThanOrEqual(1);
        expect(grep(await alertRowsText(a, [e.handle]), [e.user, e.handle]), "and is content-free: no name, and her handle only as the subject of her record's alert (REQ-CRYPT-130 items 1 and 2)").toEqual([]);
        const shown = await newPageAlerts(a, pageBefore);
        expect(shown, "dave sees the alert for erin's record on the admin page").not.toBe(pageBefore);
        expect(shown.includes(e.user), "the page's alert names no account").toBe(false);
      } finally {
        await D.stopped();
        await D.putBack(e.handle, row);
        await D.started();
        await D.dropCopy(row);
      }
      acc.waitsOut = false;
      for (let i = 0; i < lim.N; i++) await acc.signIn(e.user, { password: `wrong-${i}-${uniq("c")}`, factor: "none", headers: via(nextSource()) });
      const during = (await acc.signIn(e.user, { password: e.p0, headers: via(nextSource()), factor: "none" })).page;
      acc.waitsOut = true;
      await wait();
      for (const [label, p] of [["an unknown account name", unknown], ["a changed record", flipped], ["a wait", during]] as const) D.expectSameResponse(p, wrong, `${label} answers like a wrong password`);
      const carol = await w.handle("carol");
      const frank = await w.handle("frank");
      const entry = await D.entryOf(carol);
      const entryAlerts = await alerts();
      const entryRowsBefore = new Set(await alertRowLines(a));
      const entryPageBefore = await pageAlerts();
      // The entry is moved with the server stopped, so a cached entry cannot hide the check of the record's name.
      await D.stopped();
      await D.pointEntry(entry, frank);
      const pointedTo = (await a.sql("keyring", `select person_handle from builtin_lookup where mac = decode('${entry}', 'hex')`)).trim();
      const carolRows = (await a.sql("keyring", `select count(*) from builtin_lookup where person_handle = '${carol}'`)).trim();
      await D.started();
      try {
        const redirected = (await acc.signIn("carol", { password: D.pwOf("frank"), factor: "none" })).page;
        D.expectSameResponse(redirected, unknown, "carol's name with frank's password answers like an unknown name");
        const own = await acc.signIn("carol", { password: D.pwOf("carol"), factor: "none" });
        expect(await acc.signedIn(own.browser), "carol's own password reaches frank's record, whose name differs: no session").toBe(false);
        D.expectSameResponse(own.page, unknown, `and the response is the one for an unknown name (the entry points at ${pointedTo === frank ? "frank" : pointedTo === carol ? "carol" : "another"} before the start; carol has ${carolRows} entries left; the page: ${own.page.text.replace(/\s+/g, " ").slice(0, 300)})`);
        expect((await newAlerts(alerts, (n) => n > entryAlerts)) - entryAlerts, "the integrity alert is raised for carol's entry").toBeGreaterThanOrEqual(1);
        const raised = await alertRowsText(a, [await w.handle("frank")], entryRowsBefore);
        expect([...grep(Buffer.from(withoutRandom(raised.toString("utf8"))), ["carol"]), ...grep(raised, [await w.handle("carol"), await w.handle("frank")])], "the alert is content-free: no name, not carol's handle, and frank's only as the subject of the record the entry reached (REQ-CRYPT-130 items 1 and 2)").toEqual([]);
        expect(await newPageAlerts(a, entryPageBefore), "dave sees the alert for carol's entry on the admin page").not.toBe(entryPageBefore);
      } finally {
        await D.stopped();
        await D.pointEntry(entry, carol);
        await D.started();
      }
      expect(await signsIn("frank", D.pwOf("frank")), "frank still signs in as frank").toBe(true);
      expect(await signsIn("carol", D.pwOf("carol")), "carol signs in again once the entry is back").toBe(true);
    });
    it("TC-AUTH-049 (c) whose counter moves: sign-ins as carol, whose entry points at frank, neither disable his password at the cap, nor make him wait, nor end his own wait", { timeout: 1_200_000 }, async () => {
      const carol = await w.handle("carol");
      const frank = await w.handle("frank");
      const entry = await D.entryOf(carol);
      const unknown = await D.unknownName("carol");
      /** A wrong password of frank's own; `waitsOut` waits out the wait before it, never the one it starts. */
      const frankFails = (): Promise<unknown> => acc.signIn("frank", { password: `wrong-${uniq("c")}`, factor: "none", headers: via(nextSource()) });
      const asCarol = async (label: string): Promise<void> => {
        D.expectSameResponse((await acc.signIn("carol", { password: D.pwOf("carol"), factor: "none", headers: via(nextSource()) })).page, unknown, label);
      };
      expect(await signsIn("frank", D.pwOf("frank")), "control: frank signs in, so his count starts at zero").toBe(true);
      await D.stopped();
      await D.pointEntry(entry, frank);
      await D.started();
      try {
        for (let i = 0; i < lim.L - 1; i++) await frankFails();
        await wait();
        const m = await mark();
        for (let i = 1; i <= 3; i++) await asCarol(`(1) sign-in ${i} as carol answers like an unknown name`);
        expect(await signsInAtOnce("frank", D.pwOf("frank")), `(1) frank signs in at once (${await a.guardState(frank)})`).toBe(true);
        const disables = (await since(m)).filter((r) => r.action === "account.password_disable" && r.refs.some(([t, id]) => t === "person" && id === frank));
        expect(disables, "(1) no account.password_disable record for frank").toHaveLength(0);

        for (let i = 0; i < lim.N; i++) await frankFails();
        await asCarol("(2) the sign-in as carol answers like an unknown name");
        expect(await signsInAtOnce("frank", D.pwOf("frank")), `(2) frank's own wait still holds (${await a.guardState(frank)})`).toBe(false);
        await wait();
        expect(await signsIn("frank", D.pwOf("frank")), "(2) and he signs in after it").toBe(true);
      } finally {
        await D.stopped();
        await D.pointEntry(entry, carol);
        await D.started();
      }
      expect(await signsIn("carol", D.pwOf("carol")), "carol signs in again once the entry is back").toBe(true);
    });
    notBuilt("TC-AUTH-049 (c) timing", "the informative median response times are reported by the harness's run log, not asserted by a case");
    notBuilt("TC-AUTH-049 (d)", "personal-data erasure is not built (slice 5); the case applies to a server that offers it");

    // ---- TC-AUTH-047 ------------------------------------------------------------------------------------------------------------------------

    // ---- TC-AUTH-048 (o): the current password on the removal of the last factor (REQ-SEC-076 item 3) -----------------------------------------------------------------

    /** erin of (o): a TOTP factor as her only factor and the 10-character password P10 set through the seam, so the removal needs a new password P1 of 15 or more. */
    const erinO = async (tag: string): Promise<{ user: string; handle: string; p10: string; p1: string }> => {
      const e = await erin(tag, { short: true });
      return { user: e.user, handle: e.handle, p10: e.p0, p1: LONG_PASSWORD("p1") };
    };
    const stayed = async (e: { user: string; handle: string; p10: string }, m: number, label: string): Promise<void> => {
      expect(await recordsOf(m, e.handle, "factor.remove", "account.password_change"), `${label}: no factor.remove and no account.password_change record`).toHaveLength(0);
    };
    it("TC-AUTH-048 (o) current password on the removal of the last factor: missing, not fresh, wrong and right", { timeout: 2_400_000 }, async () => {
      const e = await erinO("e48o");
      const { user, p10, p1 } = e;
      const wrong = `wrong-${uniq("o")}`;
      const m = await mark();
      // (1) Missing: N times without the field and N times with an empty one, then P10 with no new password and a wrong current password with no new password, N times each.
      const b = await session(user, p10);
      const answers: Pg[] = [];
      for (const [label, o] of [
        ["no current password", { current: null, next: p1 }],
        ["an empty one", { current: "", next: p1 }],
        ["P10 and no new password", { current: p10, next: null }],
        ["a wrong current password and no new password", { current: wrong, next: null }],
      ] as const) {
        for (let i = 0; i < lim.N; i++) {
          const sent = await removeLast(b, o);
          expect(sent, `(1) the removal page is offered for ${label}`).toBeDefined();
          const out = (sent as NonNullable<typeof sent>).out;
          expect(out.hasForm({ action: "/remove" }) || out.status >= 400 || !/removed|no longer/i.test(out.text), `(1) ${label}: refused (${out.status} ${out.url.pathname})`).toBe(true);
          if (label === "P10 and no new password" || label === "a wrong current password and no new password") answers.push(out);
        }
      }
      expect(shape(answers[0] as Pg, [user]), "(1) the removals with P10 and with a wrong current password and no new password get the same response").toBe(shape(answers[answers.length - 1] as Pg, [user]));
      await stayed(e, m, "(1)");
      expect(await signsIn(user, p10), "(1) the factor stays bound and the sends counted nothing: P10 and a code sign her in").toBe(true);
      // (2) Not fresh: more than 10 minutes after her last verification a removal with a wrong current password is refused before any password is checked.
      await D.jump((lim.freshnessSeconds + 60) * 1000);
      for (let i = 0; i < lim.N; i++) {
        const sent = await removeLast(b, { current: wrong, next: p1 });
        const text = sent ? `${sent.out.url.pathname} ${sent.out.text}` : "no removal page";
        expect(text, "(2) the page sends her to verify a factor").toMatch(/step.?up|verify|confirm it is you|second factor/i);
      }
      await stayed(e, m, "(2)");
      expect(await signsIn(user, p10), "(2) the factor stays bound and it counted nothing").toBe(true);
      // (3) Wrong: fresh, N wrong current passwords; a sign-in with P10 and a code from another source is refused until the wait has passed, and a removal with P10 during the wait is refused.
      const b3 = await session(user, p10);
      for (let i = 0; i < lim.N; i++) {
        const sent = await removeLast(b3, { current: wrong, next: p1 });
        expect(sent, "(3) the removal page is offered").toBeDefined();
      }
      await stayed(e, m, "(3)");
      expect(await signsInAtOnce(user, p10), "(3) a sign-in with P10 and a code, sent at once, is refused until the wait has passed").toBe(false);
      await removeLast(b3, { current: p10, next: p1 });
      await stayed(e, m, "(3) the removal with P10 during the wait");
      // (4) Right: after the wait, fresh, with P10.
      await wait();
      const b4 = await session(user, p10);
      const right = await removeLast(b4, { current: p10, next: p1 });
      expect(right, "(4) the removal page is offered").toBeDefined();
      expect(await signsIn(user, p10), "(4) P10 with a code gets the response for a wrong password").toBe(false);
      expect(await signsIn(user, p10, { factor: "none" }), "(4) and P10 alone").toBe(false);
      expect(await signsIn(user, p1, { factor: "none" }), "(4) P1 alone signs her in").toBe(true);
      expect((await recordsOf(m, e.handle, "factor.remove")).length, "(4) one factor.remove record").toBe(1);
      const changed = await recordsOf(m, e.handle, "account.password_change");
      expect(changed.length, "(4) one account.password_change record").toBe(1);
      expect(changed[0]?.attrs["cause"], "(4) with cause last_factor_removed").toBe("last_factor_removed");
      await signInReadingNotices(user, p1, PASSWORD_NOTICE);
    });
    it("TC-AUTH-048 (o) further run: L consecutive wrong current passwords on the removal disable password sign-in, and the removal with P10 is then refused without checking", { timeout: 2_400_000 }, async () => {
      const e = await erinO("e48ol");
      const { user, p10, p1 } = e;
      const m = await mark();
      const mine = await session(user, p10);
      const said: string[] = [];
      for (let i = 0; i < lim.L + 2; i++) {
        if ((await since(m)).some((r) => r.action === "account.password_disable")) break;
        expect(stepUpAccepted(await acc.stepUpTotp(mine, user)), `a fresh verification before wrong removal ${i}`).toBe(true);
        const sent = await removeLast(mine, { current: `wrong-${i}-${uniq("o")}`, next: p1, from: nextSource() });
        expect(sent, "the removal page is offered").toBeDefined();
        said.push(`${i}: ${(sent as NonNullable<typeof sent>).out.status} ${(sent as NonNullable<typeof sent>).out.text.replace(/\s+/g, " ").slice(0, 80)}`);
        await wait();
      }
      expect((await since(m)).filter((r) => r.action === "account.password_disable").length, `an account.password_disable record after the wrong removals (${said.join(" | ")}; guard rows: ${(await a.sql("item", "select subject, kind, pw_failures, pw_disabled from account_guard where pw_failures > 0 or pw_disabled").catch(() => "")).trim().replace(/\n/g, " ; ")})`).toBeGreaterThanOrEqual(1);
      expect(await signsIn(user, p10), "password sign-in is disabled").toBe(false);
      expect(stepUpAccepted(await acc.stepUpTotp(mine, user)), "fresh again").toBe(true);
      await removeLast(mine, { current: p10, next: p1 });
      await stayed(e, m, "the removal with P10 after the disable");
      expect(await acc.removalPage(mine, await mine.get("/account/factors"), "totp"), "the factor stays bound").toBeDefined();
    });
    const removalAndChange = (label: string, twoSessions: boolean) => async (): Promise<void> =>
      runsUntilOneTakesEffect(label, async () => {
        let e = await erinO("e48o2");
        let tookEffect = 0;
        for (let rep = 0; rep < 20; rep++) {
          const p2 = LONG_PASSWORD("p2");
          const s1 = await session(e.user, e.p10);
          const s2 = twoSessions ? await session(e.user, e.p10) : s1;
          const changePage = await s1.get("/account/password");
          const removalPage = await acc.removalPage(s2, await s2.get("/account/factors"), "totp");
          const m = await mark();
          await Promise.all([change(s1, e.p10, p2, [], changePage), removeLast(s2, { current: e.p10, next: e.p1, ...(removalPage ? { page: removalPage } : {}) })]);
          const removed = (await recordsOf(m, e.handle, "factor.remove")).length;
          const pw = await recordsOf(m, e.handle, "account.password_change");
          const byChange = pw.filter((r) => r.attrs["cause"] === "holder").length;
          const byRemoval = pw.filter((r) => r.attrs["cause"] === "last_factor_removed").length;
          expect(byChange + removed, `${label} repetition ${rep}: at most one of the change and the removal takes effect`).toBeLessThanOrEqual(1);
          expect(byRemoval, `${label} repetition ${rep}: a removal that took effect has its record, and only then: never a factor.remove without an account.password_change with cause last_factor_removed (the locked step decides again)`).toBe(removed);
          if (byChange > 0) expect(await signsIn(e.user, p2), `${label} repetition ${rep}: the factor stays bound and P2 with a code signs her in`).toBe(true);
          else if (removed > 0) expect(await signsIn(e.user, e.p1, { factor: "none" }), `${label} repetition ${rep}: P1 alone signs her in`).toBe(true);
          else expect(await signsIn(e.user, e.p10), `${label} repetition ${rep}: neither took effect, P10 and a code sign her in`).toBe(true);
          if (byChange + removed > 0) tookEffect += 1;
          // Restore the setup: where the removal took effect she has no factor, so a new account stands in for her with a new TOTP factor; the password is set again either way.
          if (removed > 0) e = await erinO("e48o2");
          else await a.setPassword(e.user, e.p10);
          await wait();
        }
        return tookEffect;
      });
    it("TC-AUTH-048 (o2) removal and change in parallel from one fresh session: at most one takes effect", { timeout: 3_600_000 }, async () => removalAndChange("(o2) one session", false)());
    it("TC-AUTH-048 (o2) removal and change in parallel from two fresh sessions: at most one takes effect", { timeout: 3_600_000 }, async () => removalAndChange("(o2) two sessions", true)());

    // ---- TC-AUTH-048 (o3): a password on a removal that needs none (REQ-SEC-076 item 3, BP-44) ---------------------------------------------------------------------------------
    /**
     * Sends each group N times from the session `b` and returns the last answer of each group. Every send must be refused; after each group, a sign-in with `password` and a
     * correct code, sent at once from another source and without a device token, must issue a page session, so no group counts anything.
     */
    const refusedGroups = async (
      b: Browser,
      kind: "passkey" | "totp",
      user: string,
      password: string,
      groups: ReadonlyArray<readonly [string, { current?: string | null; next?: string | null; extra?: [string, string][] }]>,
      label: string,
    ): Promise<Pg[]> => {
      const answers: Pg[] = [];
      for (const [what, o] of groups) {
        // The server accepts each TOTP step once, so each probe needs a step not used yet. The clock moves to one (at most a step) BEFORE the group is sent,
        // and the probe follows the group with no clock move in between, so a wait the group might have caused is still running when the probe is sent.
        const code = await acc.code(user, { k: 1 });
        let last: Pg | undefined;
        for (let i = 0; i < lim.N; i++) {
          const sent = await removeLast(b, { ...o, kind });
          expect(sent, `${label}: the removal page is offered for ${what}`).toBeDefined();
          last = (sent as NonNullable<typeof sent>).out;
          expect(last.status, `${label} ${what}: refused (${last.status} ${last.url.pathname}: ${last.text.replace(/\s+/g, " ").slice(0, 200)})`).toBeGreaterThanOrEqual(400);
        }
        answers.push(last as Pg);
        const probe = acc.newBrowser();
        const signin = await probe.get("/signin");
        await probe.submit(signin, { field: "password" }, { username: user, password }, [[CONTRACT.codeField, code]], { headers: via(nextSource()) });
        expect(await acc.signedIn(probe), `${label} after ${what}: it counted nothing: the password and a code, sent at once from another source, sign her in`).toBe(true);
      }
      return answers;
    };
    it("TC-AUTH-048 (o3) a password on a removal that needs none: refused right or wrong, counting nothing; the removal without one is accepted", { timeout: 2_400_000 }, async () => {
      const e = await erin("e48o3", { short: true, passkey: true });
      const p10 = e.p0;
      const p1 = LONG_PASSWORD("p1");
      const wrong = `wrong-${uniq("o3")}`;
      const m = await mark();
      const b = await session(e.user, p10);
      const [wrongPair, rightPair, wrongAlone, rightAlone] = (await refusedGroups(
        b,
        "passkey",
        e.user,
        p10,
        [
          ["(1) a wrong current password and P1", { current: wrong, next: p1 }],
          ["(2) P10 and P1", { current: p10, next: p1 }],
          ["(3) a wrong current password alone", { current: wrong, next: null }],
          ["(4) P10 alone", { current: p10, next: null }],
          ["(5) P1 alone", { current: null, next: p1 }],
          ["(6) P1 in the repeat of the new password alone", { current: null, next: null, extra: [["new_password_again", p1]] }],
          ["(7) the current password field sent twice, a wrong current password both times", { current: null, next: null, extra: [["current_password", wrong], ["current_password", wrong]] }],
        ],
        "(o3)",
      )) as [Pg, Pg, Pg, Pg, Pg, Pg, Pg];
      expect(shape(wrongPair, [e.user]), "(o3) the responses to (1) and (2) are the same").toBe(shape(rightPair, [e.user]));
      expect(shape(wrongAlone, [e.user]), "(o3) the responses to (3) and (4) are the same").toBe(shape(rightAlone, [e.user]));
      expect(await recordsOf(m, e.handle, "factor.remove", "account.password_change"), "(o3) no factor.remove and no account.password_change record").toHaveLength(0);
      expect(await acc.removalPage(b, await b.get("/account/factors"), "passkey"), "(o3) the passkey stays bound").toBeDefined();
      // Then, fresh, the removal of her passkey with no password field.
      const fresh = await session(e.user, p10);
      const accepted = await removeLast(fresh, { kind: "passkey" });
      expect(accepted?.out.status ?? 500, "(o3) the removal with no password field is accepted").toBeLessThan(400);
      expect((await recordsOf(m, e.handle, "factor.remove")).length, "(o3) one factor.remove record").toBe(1);
      expect(await recordsOf(m, e.handle, "account.password_change"), "(o3) and no account.password_change record").toHaveLength(0);
      expect(await signsIn(e.user, p10), "(o3) P10 and a later code still sign her in").toBe(true);
    });
    it("TC-AUTH-048 (o3) further run: the last factor of a password of 15 code points, with a password sent, is refused right or wrong; without one it is removed", { timeout: 2_400_000 }, async () => {
      // erin's password set through the seam is P1 (at least 15 code points) and her TOTP factor is her only factor; NP is a new password of 15 code points or more.
      const e = await erin("e48o3b");
      const p1 = e.p0;
      const np = LONG_PASSWORD("np");
      const wrong = `wrong-${uniq("o3b")}`;
      const m = await mark();
      const b = await session(e.user, p1);
      const [wrongPair, rightPair, wrongAlone, rightAlone] = (await refusedGroups(
        b,
        "totp",
        e.user,
        p1,
        [
          ["(1) a wrong current password and NP", { current: wrong, next: np }],
          ["(2) P1 and NP", { current: p1, next: np }],
          ["(3) a wrong current password alone", { current: wrong, next: null }],
          ["(4) P1 alone", { current: p1, next: null }],
          ["(5) NP alone", { current: null, next: np }],
          ["(6) NP in the repeat of the new password alone", { current: null, next: null, extra: [["new_password_again", np]] }],
          ["(7) the current password field sent twice, a wrong current password both times", { current: null, next: null, extra: [["current_password", wrong], ["current_password", wrong]] }],
        ],
        "(o3) further run",
      )) as [Pg, Pg, Pg, Pg, Pg, Pg, Pg];
      expect(shape(wrongPair, [e.user]), "(o3) further run: the responses to (1) and (2) are the same").toBe(shape(rightPair, [e.user]));
      expect(shape(wrongAlone, [e.user]), "(o3) further run: the responses to (3) and (4) are the same").toBe(shape(rightAlone, [e.user]));
      expect(await recordsOf(m, e.handle, "factor.remove", "account.password_change"), "(o3) further run: no factor.remove and no account.password_change record").toHaveLength(0);
      const fresh = await session(e.user, p1);
      const accepted = await removeLast(fresh, {});
      expect(accepted?.out.status ?? 500, "(o3) further run: the removal with no password field is accepted").toBeLessThan(400);
      expect((await recordsOf(m, e.handle, "factor.remove")).length, "(o3) further run: one factor.remove record").toBe(1);
      expect(await recordsOf(m, e.handle, "account.password_change"), "(o3) further run: and no account.password_change record").toHaveLength(0);
      expect(await signsIn(e.user, p1, { factor: "none" }), "(o3) further run: P1 alone signs her in").toBe(true);
      expect(await signsIn(e.user, np, { factor: "none" }), "(o3) further run: NP does not").toBe(false);
    });

    it("TC-AUTH-048 (confirm field) a new password typed twice differently is refused and nothing is counted or changed, on /account/password and on the removal of the last factor", { timeout: 900_000 }, async () => {
      const e = await erinO("e48c");
      const m = await mark();
      const b = await session(e.user, e.p10);
      const typed = LONG_PASSWORD("c1");
      const other = LONG_PASSWORD("c2");
      for (let i = 0; i < lim.N + 1; i++) {
        const pg = await b.get("/account/password");
        const f = pg.forms().find((x) => /account\/password/.test(x.action || pg.url.pathname) && x.fields.some(([n]) => /^new/i.test(n)));
        expect(f, "the change page offers its form").toBeDefined();
        const form = f as NonNullable<typeof f>;
        await b.postForm(new URL(form.action || pg.url.pathname, pg.url).pathname, [...form.fields.filter(([n]) => CONTRACT.csrfFieldPattern.test(n)), ["current_password", e.p10], ["new_password", typed], ["new_password_again", other]]);
      }
      expect(await recordsOf(m, e.handle, "account.password_change"), "the change with a mismatch took no effect").toHaveLength(0);
      for (let i = 0; i < lim.N + 1; i++) {
        const sent = await removeLast(b, { current: e.p10, next: typed, again: other });
        expect(sent, "the removal page is offered").toBeDefined();
      }
      await stayed(e, m, "the removal with a mismatch");
      expect(await signsIn(e.user, e.p10), "the mismatches counted nothing: P10 and a code still sign her in at once").toBe(true);
    });

    it("TC-AUTH-047 (a) refused in a recovery session: the removal of the TOTP factor with and without a new password and every password request change nothing", { timeout: 900_000 }, async () => {
      const { user, handle, p0 } = await erin("e47ar", { short: true });
      const p1 = LONG_PASSWORD("p1");
      const rec = await acc.signIn(user, { password: p0, factor: "recovery" });
      expect(await acc.recoveryLive(rec.browser), "control: the recovery session is live").toBe(true);
      const m = await mark();
      const b = rec.browser;
      const answers: string[] = [];
      const note = (label: string, r: Pg): void => void answers.push(`${label}: ${r.status} ${r.url.pathname} ${r.text.replace(/\s+/g, " ").slice(0, 100)}`);
      const removal = await acc.removalPage(b, await b.get("/recover"), "totp");
      expect(removal, "the recovery page offers the removal of the TOTP factor").toBeDefined();
      const pageOf = removal as Pg;
      // With a password shorter than 15 code points the page offers no form at all (the last factor stays); where it does, its form is sent as it is, once with no new password and once with P1.
      const form = pageOf.forms().find((f) => /remove/.test(f.action));
      if (form !== undefined) {
        note("remove, no new password", await b.submitForm(pageOf, form, {}));
        const again = await acc.removalPage(b, await b.get("/recover"), "totp");
        if (again !== undefined) note("remove, P1 given", await b.submitForm(again, again.forms().find((x) => /remove/.test(x.action)) ?? form, {}, [["new_password", p1]]));
      } else {
        answers.push(`the removal page offers no form (${pageOf.text.replace(/\s+/g, " ").slice(0, 120)})`);
      }
      // Every request of the declaration, with this session's anti-CSRF token (read from the recovery page) and the password fields it names.
      const ref = /\/([^/]+)\/remove$/.exec(pageOf.url.pathname)?.[1] ?? "";
      const recoverPage = await b.get("/recover");
      const token = recoverPage.csrf() ?? pageOf.csrf();
      expect(token, "control: the recovery session's pages carry an anti-CSRF token").toBeDefined();
      const csrfName = Object.keys({ ...recoverPage.hidden(), ...pageOf.hidden() }).find((n) => CONTRACT.csrfFieldPattern.test(n)) ?? "csrf";
      const base: Array<[string, string]> = [[csrfName, token as string]];
      // The full field set of the declaration, whether or not the page offers a form: the current password, the new one and its retype.
      for (const path of [`/recover/${ref}/remove`, `/account/factors/${ref}/remove`]) note(`POST ${path}`, await b.postForm(path, [...base, ["current_password", p0], ["new_password", p1], ["new_password_again", p1]]));
      note("POST /account/password", await b.postForm("/account/password", [...base, ["current_password", p0], ["new_password", p1], ["new_password_again", p1]]));
      const records = (await since(m)).filter((x) => x.action === "factor.remove" || x.action === "account.password_change");
      expect(records, `no factor.remove or account.password_change record after the recovery (${answers.join(" | ")})`).toHaveLength(0);
      await D.jump(601_000); // the recovery session ends 10 minutes after it started
      expect(await signsIn(user, p1), "after the session ends P1 gets the response for a wrong password").toBe(false);
      await wait();
      expect(await signsIn(user, p0), `P0 and a later code of the TOTP factor, which stayed bound, issue a page session (${answers.join(" | ")})`).toBe(true);
      expect((await changeRecords(m, handle)).length, "no password change").toBe(0);
    });

    it("TC-AUTH-047 (a2) parallel removals in a recovery session: at most one is applied, a factor stays bound, no password is asked for", { timeout: 900_000 }, async () => {
      const { user, p0 } = await erin("e47a", { passkey: true, short: true });
      const rec = await acc.signIn(user, { password: p0, factor: "recovery" });
      expect(await acc.recoveryLive(rec.browser), "control: the recovery session is live").toBe(true);
      const page = await rec.browser.get("/recover");
      const t = await acc.removalPage(rec.browser, page, "totp");
      const k = await acc.removalPage(rec.browser, page, "passkey");
      expect(t !== undefined && k !== undefined, "the recovery page offers both removals").toBe(true);
      const send = (p: Pg): Promise<Pg> => rec.browser.submit(p, { action: /remove/ });
      const results = await Promise.all([send(t as Pg), send(k as Pg)]);
      for (const r of results) expect(r.forms().some((f) => f.fields.some(([n]) => /new/i.test(n))), "no password is asked for").toBe(false);
      await D.jump(60_000);
      const remaining = (await acc.signIn(user, { password: p0 })).askedForCode || !(await acc.signInPasskey(user, {}, { password: p0 })).refused;
      expect(remaining, `at least one factor stays bound (the two answers: ${results.map((r) => `${r.status} ${r.text.replace(/\s+/g, " ").slice(0, 160)}`).join(" | ")})`).toBe(true);
    });

    it("TC-AUTH-047 (b), (c1) binding stays allowed in a recovery session and replaces the old factor; the removal giving a new password is refused before r + H and accepted after", { timeout: 1_200_000 }, async () => {
      const { user, handle, p0 } = await erin("e47b", { short: true });
      const oldSecret = (acc.holder(user).totp as NonNullable<ReturnType<typeof acc.holder>["totp"]>).secret;
      const rec = await acc.signIn(user, { password: p0, factor: "recovery" });
      const enrolled = await acc.enrolTotp(rec.browser, user, { base: "/recover" });
      expect(enrolled.confirmPage.status, "the binding succeeds without a step-up").toBeLessThan(400);
      expect(enrolled.confirmPage.forms().some((f) => f.fields.some(([n]) => /password/i.test(n))), "and asks for no password").toBe(false);
      await acc.settle(user);
      await D.jump(60_000);
      const oldCode = await acc.signIn(user, { password: p0, factor: "typed", code: totpAt(oldSecret, a.serverNow(), 0) });
      expect(await acc.signedIn(oldCode.browser), "codes of the old factor are refused afterwards").toBe(false);
      await wait();
      expect(await signsIn(user, p0), "after the recovery session ends, P0 and a later code of the new factor sign her in").toBe(true);
      const p1 = LONG_PASSWORD("p1");
      const m = await mark();
      const b1 = await session(user, p0);
      const early = await removeFactor(b1, "totp", p1, p0);
      expect(await signsIn(user, p0), `refused before r + H (the page: ${early?.out.text.replace(/\s+/g, " ").slice(0, 300)}) and nothing changes: P0 and a later code still sign her in`).toBe(true);
      expect((await since(m)).filter((x) => x.action === "factor.remove"), `no factor.remove record (the page: ${early?.out.text.replace(/\s+/g, " ").slice(0, 300)})`).toHaveLength(0);
      await D.jump(H.afterRecovery);
      const b2 = await session(user, p0);
      await removeFactor(b2, "totp", p1, p0);
      expect(await signsIn(user, p0, { factor: "none" }), "after r + H: P0 is refused").toBe(false);
      expect(await signsIn(user, p1, { factor: "none" }), "and P1 alone signs her in").toBe(true);
      expect((await changeRecords(m, handle)).length, "the removal with a new password writes account.password_change").toBe(1);
    });

    it("TC-AUTH-047 (c2) steward: the removal giving a new password is refused before r + H and accepted after a step-up", { timeout: 1_200_000 }, async () => {
      const user = uniq("e47c");
      const c0 = "c0-10chars";
      const p1 = LONG_PASSWORD("p1");
      await a.addUser({ username: user, password: LONG_PASSWORD("first"), groups: ["G-fin"] });
      await a.addSteward(w.scope("S-fin"), user);
      scratchStewards.push(user);
      await acc.enrolTotp((await acc.pageSession(user)).browser, user);
      await acc.settle(user);
      await a.setPassword(user, c0);
      await D.jump(Math.max(H.afterFirst, H.afterRecovery));
      const rec = await acc.signIn(user, { password: c0, factor: "recovery" });
      await acc.enrolTotp(rec.browser, user, { base: "/recover" });
      await acc.settle(user);
      const b = await session(user, c0);
      expect(stepUpAccepted(await acc.stepUpTotp(b, user)), "she steps up with the new factor").toBe(true);
      await removeFactor(b, "totp", p1, c0);
      expect(await signsIn(user, c0), "before r + H the removal is not applied and C0 still signs her in with a code of the new factor").toBe(true);
      await D.jump(H.afterRecovery);
      const b2 = await session(user, c0);
      expect(stepUpAccepted(await acc.stepUpTotp(b2, user))).toBe(true);
      await removeFactor(b2, "totp", p1, c0);
      expect(await signsIn(user, p1, { factor: "none" }), "after r + H the same removal succeeds and P1 alone signs her in").toBe(true);
    });

    it("TC-AUTH-047 (c3) password-only session: a step-up in a session that signed in with the password alone does not allow the change during the hold", { timeout: 900_000 }, async () => {
      // S1 lives as long as a page session does (24 hours), so the case needs a first-binding hold Hb shorter than that: the test build declares one in /__test/limits
      // (REQ-SEC-080 item 5). Where none is declared the case is not applicable (the spec says so) and reports that; a skip is only a static declaration, so it ends here.
      if (!(H.first + 120_000 < 24 * 3600 * 1000)) {
        console.log("[not applicable] TC-AUTH-047 (c3): the server declares no first-binding hold Hb shorter than a page session (24 hours) in /__test/limits, so a password-only session cannot outlast Hb");
        return;
      }
      const user = uniq("e47c3");
      const a0 = LONG_PASSWORD("alice-zero");
      await a.addUser({ username: user, password: a0, groups: [] });
      const s1 = await acc.signIn(user, { password: a0, factor: "none" });
      await acc.enrolTotp(s1.browser, user);
      await D.jump(H.afterFirst);
      expect(await acc.signedIn(s1.browser), "S1 stays open past b + Hb").toBe(true);
      await acc.settle(user);
      expect(stepUpAccepted(await acc.stepUpTotp(s1.browser, user)), "she steps up with a code of the factor").toBe(true);
      const m = await mark();
      await change(s1.browser, a0, LONG_PASSWORD("one"));
      expect(await changeRecords(m, await w.handle(user)), "refused: S1's sign-in used the password alone").toHaveLength(0);
      const p1 = LONG_PASSWORD("two");
      await change(await session(user, a0), a0, p1);
      expect(await signsIn(user, p1), "S2, a sign-in with the password and a code, makes the same change").toBe(true);
    });

    const signIn47 = async (user: string, password: string): Promise<{ ok: boolean; text: string }> => {
      const r = await acc.signIn(user, { password, factor: "none" });
      return { ok: await acc.signedIn(r.browser), text: `${r.page.status}: ${r.page.text.replace(/\s+/g, " ").slice(0, 200)}; ${await a.guardState()}` };
    };
    it("TC-AUTH-047 (e) a factor bound before the recovery: both removals are accepted at once before r + H", { timeout: 1_200_000 }, async () => {
      const { user, p0 } = await erin("e47e", { passkey: true, short: true });
      const p1 = LONG_PASSWORD("p1");
      const rec = await acc.signIn(user, { password: p0, factor: "recovery" });
      await acc.enrolTotp(rec.browser, user, { base: "/recover" });
      await acc.settle(user);
      const viaPasskey = await acc.signInPasskey(user, {}, { password: p0 });
      expect(viaPasskey.refused, "she signs in with P0 and her passkey").toBe(false);
      expect((await removeFactor(viaPasskey.browser, "totp"))?.out.status ?? 500, "the new TOTP factor is removed").toBeLessThan(400);
      expect((await removeFactor(viaPasskey.browser, "passkey", p1, p0))?.out.status ?? 500, "then the passkey, giving P1 as the new password").toBeLessThan(400);
      const lastOut = await signIn47(user, p1);
      expect(lastOut.ok, `afterwards P1 alone signs her in (${lastOut.text})`).toBe(true);
    });
    it("TC-AUTH-047 (f) after a reset, no factor: the password change is refused before and after r + H; after a binding at b it is refused until the later of r + H and b + Hb with the end on the page, then accepted with a fresh verification", { timeout: 2_400_000 }, async () => {
      // REQ-SEC-080 items 4 and 5, 076 items 3 and 5, 077 item 4. erin's password P1 has 15 or more code points; "that way" is the page of REQ-SEC-081.
      const { user, handle, p0: p1 } = await erin("e47f");
      const reset = await a.admin.reset(await a.admin.fresh("dave"), handle);
      expect(outcomeOf(reset.out), `dave resets erin's factors (${reset.out.text.replace(/\s+/g, " ").slice(0, 200)})`).toBe("ok");
      acc.forget(user);
      const m = await mark();
      const before = await acc.signIn(user, { password: p1, factor: "none" });
      expect(await acc.signedIn(before.browser), "she signs in with P1 alone").toBe(true);
      await change(before.browser, p1, LONG_PASSWORD("f1"));
      expect(await changeRecords(m, handle), "before r + H: refused").toHaveLength(0);
      await D.jump(H.afterRecovery);
      const after = await acc.signIn(user, { password: p1, factor: "none" });
      expect(await acc.signedIn(after.browser), "after r + H she signs in with P1 alone").toBe(true);
      await change(after.browser, p1, LONG_PASSWORD("f2"));
      expect(await changeRecords(m, handle), "after r + H: still refused, she has no active factor and so no freshness window").toHaveLength(0);
      expect(await signsIn(user, p1, { factor: "none" }), "her password is unchanged").toBe(true);
      // In that session she binds a TOTP factor at b; r + H has passed, so the later of the two is b + Hb.
      await acc.enrolTotp(after.browser, user);
      const b = a.serverNow();
      await acc.settle(user);
      const held = await session(user, p1);
      const refused = await change(held, p1, LONG_PASSWORD("f3"));
      expectHoldEnd(refused.page.text, new Date(b.getTime() + H.first), "(f) the page says when the hold ends");
      expect(await changeRecords(m, handle), "before b + Hb: refused").toHaveLength(0);
      await D.jump(H.afterFirst);
      const p2 = LONG_PASSWORD("f4");
      const ok = await session(user, p1);
      await change(ok, p1, p2);
      expect((await changeRecords(m, handle)).length, "after b + Hb, with a fresh verification of that factor: accepted").toBe(1);
      expect(await signsIn(user, p2), "P2 and a code sign her in").toBe(true);
    });
    it("TC-AUTH-047 (d1) member: an attacker's recovery binds its factor but sets no password; erin and every admin are told; dave's reset lets erin bind again with P0 unchanged", { timeout: 2_400_000 }, async () => {
      // REQ-SEC-080 items 1 to 4, 077 items 4 and 5, 076 item 3, 063. The harness acts as an attacker holding P0 (10 code points) and one recovery code.
      const { user, handle, p0 } = await erin("e47d1", { short: true });
      const p1 = LONG_PASSWORD("d1");
      const m = await mark();
      const rec = await acc.signIn(user, { password: p0, factor: "recovery" });
      expect(await acc.recoveryLive(rec.browser), "control: the attacker's recovery session is live").toBe(true);
      await acc.enrolTotp(rec.browser, user, { base: "/recover" });
      const attackerSecret = acc.holder(user).totp?.secret as Buffer;
      const removal = await acc.removalPage(rec.browser, await rec.browser.get("/recover"), "totp");
      const form = removal?.forms().find((f) => /remove/.test(f.action));
      if (removal && form) await rec.browser.submitForm(removal, form, {}, [["new_password", p1], ["new_password_again", p1]]);
      const answers = await everyPasswordRequest(rec.browser, p0, p1);
      expect(await changeRecords(m, handle), `every password request is refused (${answers.join(" | ")})`).toHaveLength(0);
      const told = (await a.sql("item", `select person_handle from notices where subject_handle = ${lit(handle)} and kind = 'recovery_used'`)).split(/\s+/).filter((x) => x !== "");
      expect(told, "erin receives the notice of the recovery").toContain(handle);
      expect(told, "and so does every admin (dave)").toContain(await w.handle("dave"));
      await D.jump(601_000); // the recovery session ends
      expect(await signsIn(user, p1), "P1 with a code of the attacker's factor gets the response for a wrong password").toBe(false);
      await wait();
      expect(await signsIn(user, p0), "P0 and a later code of the attacker's factor issue a page session: the password is unchanged").toBe(true);
      // Before r + H the attacker, signed in with P0 and a code, removes its factor giving P1: refused (REQ-SEC-080 item 4).
      const held = await session(user, p0);
      await removeFactor(held, "totp", p1, p0);
      expect(await changeRecords(m, handle), "before r + H the removal giving P1 is refused").toHaveLength(0);
      // dave resets erin's factors; erin signs in with P0 alone (only the binding session, P0 being short), binds a factor and signs in with it.
      expect(outcomeOf((await a.admin.reset(await a.admin.fresh("dave"), handle)).out), "dave resets erin's factors").toBe("ok");
      acc.forget(user);
      const s = await acc.signIn(user, { password: p0, factor: "none" });
      const factors = await s.browser.get("/account/factors");
      expect(factors.hasForm({ action: /totp\/start/ }), "erin's sign-in with P0 alone opens the binding session").toBe(true);
      expect(/name="new_password/.test(s.page.html) || /name="new_password/.test(factors.html), "no new password is asked for").toBe(false);
      await acc.enrolTotp(s.browser, user);
      await acc.settle(user);
      expect(await signsIn(user, p0), "erin signs in with P0 and a later code of her factor: a page session is issued").toBe(true);
      expect(await changeRecords(m, handle), "and no password was set").toHaveLength(0);
      await wait();
      expect(await acc.signedIn((await acc.signIn(user, { password: p0, factor: "typed", code: totpAt(attackerSecret, a.serverNow(), 0) })).browser), "codes of the attacker's factor are refused").toBe(false);
    });
    notBuilt("TC-AUTH-047 (d2), (g) second part", "(d2) and the second part of (g) need the local operator command of REQ-SEC-079 (BP-30)");
    it("TC-AUTH-047 (g) first part: the binding session after an admin reset issues nothing and sets no password; the attacker's factor is removed by a second reset and P0 is unchanged", { timeout: 2_400_000 }, async () => {
      // REQ-SEC-063, 076 items 3 and 5, 080 item 4. The harness acts as an attacker holding P0.
      const { user, handle, short: p0, b } = await bindingAfterReset("e47g");
      const p1 = LONG_PASSWORD("g1");
      const m = await mark();
      // No authorization code or token: the OAuth flow for claude in the binding session ends without a code.
      const cl = w.client("claude");
      const stop = { stopAt: cl.redirectUri };
      const flow = await b.get(a.authorizeUrl(cl).path, stop);
      const codeOf = (x: Pg): string | null => new URL(x.trail.at(-1)?.location ?? "http://x/").searchParams.get("code");
      let last = flow;
      const consent = flow.forms().find((f) => /authorize/.test(f.action));
      if (consent) last = await b.postForm(new URL(consent.action, flow.url), [...consent.fields.filter(([n]) => n !== "decision"), ["decision", "approve"]], stop);
      expect(codeOf(flow) ?? codeOf(last), "the OAuth flow for claude issues no authorization code").toBeNull();
      const answers = await everyPasswordRequest(b, p0, p1);
      const approvals = await b.get("/approvals");
      expect(approvals.url.pathname === "/approvals" && approvals.status === 200, `the approval page does not open (${approvals.status} ${approvals.url.pathname})`).toBe(false);
      expect((await since(m)).filter((r) => /^(factor\.|account\.password_change|session\.)/.test(r.action)), `nothing changed (${answers.join(" | ")})`).toHaveLength(0);
      // A binding request 10 minutes and 1 second after the session started is refused.
      const loaded = await b.get("/account/factors"); // the binding form, loaded while the session is live
      expect(loaded.hasForm({ action: /totp\/start/ }), "control: the binding session offers the binding").toBe(true);
      await D.jump(601_000);
      const late = await b.submit(loaded, { action: /totp\/start/ });
      expect(/otpauth:/.test(late.html), `a binding request after 10 minutes and 1 second is refused (${late.status} ${late.url.pathname})`).toBe(false);
      // The attacker signs in again with P0 alone and binds a factor of its own: no new password; erin and every admin get the notice of the binding.
      const noticesBefore = await a.sql("item", `select count(*) from notices where subject_handle = ${lit(handle)} and kind like 'factor%'`);
      const attacker = (await acc.signIn(user, { password: p0, factor: "none" })).browser;
      const attackerFactor = await acc.enrolTotp(attacker, user);
      expect(attackerFactor.recoveryCodes?.length ?? 0, "the attacker's binding succeeds without a new password").toBeGreaterThan(0);
      const attackerSecret = acc.holder(user).totp?.secret as Buffer;
      expect((await a.sql("item", `select count(*) from notices where subject_handle = ${lit(handle)} and kind like 'factor%'`)).trim(), "erin and every admin receive the notice of the binding").not.toBe(noticesBefore.trim());
      // dave resets again at r; erin signs in with P0 alone, binds her own factor, and signs in with P0 and a later code of it.
      await D.jump(60_000);
      expect(outcomeOf((await a.admin.reset(await a.admin.fresh("dave"), handle)).out), "dave resets erin's factors again").toBe("ok");
      acc.forget(user);
      const own = (await acc.signIn(user, { password: p0, factor: "none" })).browser;
      await acc.enrolTotp(own, user);
      await acc.settle(user);
      expect(await signsIn(user, p0), "a page session is issued with P0 and a later code of erin's factor: P0 is unchanged").toBe(true);
      await wait();
      expect(await acc.signedIn((await acc.signIn(user, { password: p0, factor: "typed", code: totpAt(attackerSecret, a.serverNow(), 0) })).browser), "codes of the attacker's factor are refused").toBe(false);
      await wait();
      const held = await session(user, p0);
      await removeFactor(held, "totp", p1, p0);
      expect(await changeRecords(m, handle), "before r + H the removal giving P1 is refused").toHaveLength(0);
      expect(await signsIn(user, p0), "P0 still signs her in").toBe(true);
    });
  });
}
