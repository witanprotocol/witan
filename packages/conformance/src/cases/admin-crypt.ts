// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Slice 3 admin page cases of spec/security/crypto/conformance-cases.md: TC-CRYPT-036 (setup codes at rest and in use), 037 (the admin page leaks no identifier, name or cache)
// and 038 (group and scope names stay sealed under uniqueness), built-in directory mode, with storage access. Written from the spec text. Storage is changed with the
// owner credentials the slice 2c cases use (never a seam route), and every change is undone in `finally`. Grep limits (spec section 1): the canaries are 16 random letters,
// so they are longer than 8 bytes and searched in every encoding; the group and scope canaries use letters whose UTS #39 skeleton is the letter itself, so the key form,
// upper case, lower case and skeleton of a name are the forms `nameForms` computes (Cass N2). TC-CRYPT-037 (a)'s out-of-band notice is declared not built (REQ-SEC-062 item 4).
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ADMIN_PATH, type AlertCard, outcomeOf } from "../admin-driver.js";
import { ADMIN_FIXTURE } from "../fixture.js";
import { grep, nameCanary, nameForms, setupCodeStrings } from "../grep.js";
import type { Browser, Pg } from "../pages.js";
import { uniq } from "./approval-support.js";
import { adminSupport } from "./admin-support.js";
import { fixtureSanity } from "./leak.js";
import { newAlerts, newPageAlerts, notBuilt } from "./support.js";
import { canaryBody, type World } from "./world.js";

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const randomCode = (): string => {
  const c = [...randomBytes(16)].map((b) => CROCKFORD[b % 32]).join("");
  return `${c.slice(0, 4)}-${c.slice(4, 8)}-${c.slice(8, 12)}-${c.slice(12)}`;
};
const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;

export function adminCryptCases(w: World): void {
  const S = adminSupport(w);
  const { a, acc, adm, D } = S;

  const sanity = (where: string) => async (): Promise<void> => {
    await w.ensure();
    await a.resetTime();
    w.forget();
    await fixtureSanity(w, where);
  };
  const clean = (where: string) => async (): Promise<void> => {
    await a.resetTime();
    w.forget();
    await a.clearFaults().catch(() => undefined);
    await fixtureSanity(w, where);
  };
  const setup = (name: string, code: string, password: string): Promise<Pg> => adm.setup(acc.newBrowser(), name, code, password);
  const created = async (prefix: string): Promise<{ name: string; handle: string; code: string }> => {
    const d = await S.fresh("dave");
    const name = uniq(prefix);
    const r = await adm.createAccount(d, name);
    expect(r.code, `${name} is created and the code is shown once (${r.out.text.slice(0, 160)})`).toBeDefined();
    return { name, handle: await w.handle(name), code: r.code as string };
  };
  const waitOut = async (): Promise<void> => D.jump(((await S.limits()).longestWaitSeconds + 1) * 1000);
  const alertsText = async (): Promise<string> => (await adm.alertRows(await S.fresh("dave"))).join("\n");
  const alertsRaised = async (before: string, label: string): Promise<void> => expect(await newPageAlerts(a, before), `${label}: the integrity alert is raised`).not.toBe(before);
  /** The response of a random code for an account name that reaches no account, with the name it sent (the page may give the typed name back). */
  const wrongCodeBaseline = async (password: string): Promise<{ page: Pg; name: string }> => {
    const name = `${ADMIN_FIXTURE.unknownName}${uniq("")}`;
    return { page: await setup(name, randomCode(), password), name };
  };
  /** The setup answer for `name` is the one response of a wrong code (REQ-CRYPT-128 item 3), the typed names masked. */
  const sameAsWrong = (b: { page: Pg; name: string }, x: Pg, name: string, label: string): void => D.expectSameResponse(b.page, x, label, [b.name, name]);

  // ============================================================================================================================================================
  describe("TC-CRYPT-036 setup codes at rest and in use", () => {
    beforeAll(sanity("TC-CRYPT-036 start"), 240_000);
    afterAll(clean("TC-CRYPT-036 end"), 120_000);

    it("TC-CRYPT-036 (a) a code is never stored or shown again: it and its hash are in no dump, log line, export line or URL (REQ-CRYPT-111 item 12, 128 items 3 and 9)", { timeout: 600_000 }, async () => {
      const mark = await a.markLogs();
      const m = await S.mark();
      const d = await S.fresh("dave");
      const name = uniq("p36a");
      const r = await adm.createAccount(d, name);
      const code = r.code as string;
      expect(code, "the code is shown once").toBeDefined();
      const handle = await w.handle(name);
      const strings = setupCodeStrings(code, [handle]);
      const dumps = await a.dumps();
      expect(grep(dumps.itemStore, strings), "no logical dump of the item store holds the code or its hash").toEqual([]);
      expect(grep(dumps.keyring, strings), "no logical dump of the keyring holds the code or its hash").toEqual([]);
      const logs = await a.logs(mark);
      expect(grep(Buffer.from(`${logs.server}\n${logs.database}`, "utf8"), strings), "no application log line holds the code or its hash").toEqual([]);
      const exported = await a.auditExport({ openDetails: true });
      expect(grep(Buffer.from(exported.text, "utf8"), strings), "no line of the audit export holds the code or its hash").toEqual([]);
      const actions = (await S.since(m)).map((x) => x.action);
      expect(actions, "the export shows account.create").toContain("account.create");
      expect(actions, "and account.setup_code").toContain("account.setup_code");
      expect(d.requested.some((u) => u.includes(code) || u.includes(code.replace(/-/g, ""))), "the code is in no URL the pages requested").toBe(false);
      for (const path of [ADMIN_PATH.overview, ADMIN_PATH.accounts, ADMIN_PATH.account(handle), ADMIN_PATH.alerts, ADMIN_PATH.audit]) {
        expect((await d.get(path)).text.includes(code), `${path} does not show the code again`).toBe(false);
      }
    });

    it("TC-CRYPT-036 (b) sealed state cannot be rolled back: a row put back makes the old code fail, the record fail to open and the alert rise (REQ-CRYPT-111 item 2, 128)", { timeout: 1_800_000 }, async () => {
      const runs: [string, (p: { name: string; handle: string; code: string }) => Promise<string | undefined>][] = [
        ["a new code is issued", async (p) => (await adm.newSetupCode(await S.fresh("dave"), p.handle)).code],
        ["the code is cancelled", async (p) => {
          await adm.cancelSetupCode(await S.fresh("dave"), p.handle);
          return undefined;
        }],
        ["paul completes setup with C1", async (p) => {
          const pw = `third-run-${randomBytes(6).toString("hex")}`;
          expect((await setup(p.name, p.code, pw)).status, "setup with C1 is accepted").toBeLessThan(400);
          return pw;
        }],
      ];
      for (const [label, act] of runs) {
        const p = await created("p36b");
        const copy = await D.copyRow(p.handle);
        const before = await alertsText();
        try {
          const out = await act(p);
          await D.putBack(p.handle, copy);
          const baseline = await wrongCodeBaseline(ADMIN_FIXTURE.password20);
          sameAsWrong(baseline, await setup(p.name, p.code, ADMIN_FIXTURE.password20), p.name, `${label}: C1 gets the one response of a wrong code`);
          await alertsRaised(before, label);
          if (label.startsWith("paul completes")) expect(await acc.signedIn((await acc.signIn(p.name, { password: out as string, factor: "none" })).browser), `${label}: the password set before the roll back does not sign in`).toBe(false);
          if (label.startsWith("a new code") && out !== undefined) {
            // C2 expires at its sealed time whatever any class M column says (REQ-CRYPT-111 item 12): past the expiry it is refused too.
            await D.jump(73 * 3600 * 1000);
            sameAsWrong(await wrongCodeBaseline(ADMIN_FIXTURE.password20), await setup(p.name, out, ADMIN_FIXTURE.password20), p.name, `${label}: C2 after its sealed expiry`);
            await a.resetTime();
            w.forget();
          }
        } finally {
          await D.dropCopy(copy);
        }
      }
    });

    it("TC-CRYPT-036 (c) before setup a password sign-in with an empty or any password gets the response of a wrong password", { timeout: 600_000 }, async () => {
      const p = await created("p36c");
      const wrong = await D.wrongPassword(p.name);
      for (const password of ["", `any-${uniq("p")}`]) {
        const attempt = await acc.signIn(p.name, { password, factor: "none" });
        expect(await acc.signedIn(attempt.browser), "no session").toBe(false);
        D.expectSameResponse(wrong, attempt.page, `a ${password === "" ? "empty" : "wrong"} password before setup`);
        await waitOut();
      }
    });

    it("TC-CRYPT-036 (d) single use: two posts at the same moment with different passwords, 20 times: exactly one sets the password and the record opens", { timeout: 1_800_000 }, async () => {
      for (let i = 0; i < 20; i++) {
        const p = await created("p36d");
        const [pw1, pw2] = [`first-${randomBytes(6).toString("hex")}`, `second-${randomBytes(6).toString("hex")}`];
        await Promise.all([setup(p.name, p.code, pw1), setup(p.name, p.code, pw2)]);
        const works = [await acc.signedIn((await acc.signIn(p.name, { password: pw1, factor: "none" })).browser), await acc.signedIn((await acc.signIn(p.name, { password: pw2, factor: "none" })).browser)];
        expect(works.filter(Boolean), `repetition ${String(i + 1)}: exactly one of the two passwords is the password (${works.join(",")})`).toHaveLength(1);
      }
    });

    it("TC-CRYPT-036 (e) equal answers: every situation that is not a valid code gets the one response", { timeout: 1_800_000 }, async () => {
      const P = ADMIN_FIXTURE.password20;
      const baseline = await wrongCodeBaseline(P);
      const same = (x: Pg, name: string, label: string): void => sameAsWrong(baseline, x, name, label);
      const other = `${ADMIN_FIXTURE.unknownName}${uniq("")}`;
      same(await setup(other, randomCode(), P), other, "an unknown name");
      const none = await D.plainAccount("p36e0"); // an account that has no code
      same(await setup(none.user, randomCode(), P), none.user, "an account with no code");
      const cancelled = await created("p36e1");
      await adm.cancelSetupCode(await S.fresh("dave"), cancelled.handle);
      same(await setup(cancelled.name, cancelled.code, P), cancelled.name, "a cancelled code");
      const wrong = await created("p36e3");
      same(await setup(wrong.name, randomCode(), P), wrong.name, "a wrong code");
      const used = await created("p36e4");
      expect((await setup(used.name, used.code, ADMIN_FIXTURE.password15)).status, "control: the code works once").toBeLessThan(400);
      same(await setup(used.name, used.code, P), used.name, "a used code");
      same(await setup(used.name, randomCode(), P), used.name, "an account whose setup has completed");
      // A wrong code sent with a new password that equals the local part of the account's email address (REQ-PRIN-029 item 4.2): this build has no email address, so the account name stands for it.
      const echo = await created("p36e5");
      same(await setup(echo.name, randomCode(), `${echo.name}${"x".repeat(Math.max(0, 15 - echo.name.length))}`), echo.name, "a wrong code with a password equal to the account's name");
      const expired = await created("p36e6");
      await D.jump(73 * 3600 * 1000);
      same(await setup(expired.name, expired.code, P), expired.name, "an expired code");
      await a.resetTime();
      w.forget();
      // A voided code: the number of failures the server documents, then the right code.
      const lim = await S.limits();
      const voided = await created("p36e7");
      for (let i = 0; i < (lim.setupVoidFailures ?? 10); i++) {
        await setup(voided.name, randomCode(), P);
        await waitOut();
      }
      same(await setup(voided.name, voided.code, P), voided.name, "a voided code");
    });

    it("TC-CRYPT-036 (f) a code is never a factor: after setup it is refused on the setup page, as a code at sign-in, as a recovery code and at a step-up", { timeout: 600_000 }, async () => {
      const p = await created("p36f");
      expect((await setup(p.name, p.code, ADMIN_FIXTURE.password20)).status, "setup completes").toBeLessThan(400);
      sameAsWrong(await wrongCodeBaseline(ADMIN_FIXTURE.password20), await setup(p.name, p.code, ADMIN_FIXTURE.password20), p.name, "the setup page");
      // A sign-in asks for a code only of an account with a factor: paul binds TOTP first (his long password alone signs him in), so the setup code is
      // tried where a second factor's code goes.
      const session = (await acc.signIn(p.name, { password: ADMIN_FIXTURE.password20, factor: "none" })).browser;
      await acc.enrolTotp(session, p.name);
      await acc.settle(p.name);
      const typed = await acc.signIn(p.name, { password: ADMIN_FIXTURE.password20, factor: "typed", code: p.code });
      expect(typed.askedForCode, "control: the sign-in asks for a code").toBe(true);
      expect(await acc.signedIn(typed.browser), "the code is not accepted at sign-in as a second factor").toBe(false);
      for (const path of ["/recover", "/stepup"]) {
        const page = await session.get(path);
        if (!page.hasForm({ field: "code" })) continue;
        const out = await session.submit(page, { field: "code" }, { code: p.code });
        expect(outcomeOf(out) === "ok" && out.chain.some((u) => u.pathname === "/"), `${path} does not accept the code (${out.url.pathname})`).toBe(false);
      }
    });

    it("TC-CRYPT-036 (g) the lookup entry is checked on the setup page: an entry pointed at another account's handle is refused, nothing changes, the alert rises", { timeout: 600_000 }, async () => {
      const paul = await created("p36g");
      const other = await created("p36g2");
      const mac = await D.entryOf(paul.handle);
      expect(mac, "control: the keyring holds paul's builtin-name entry").not.toBe("");
      const before = await alertsText();
      await D.pointEntry(mac, other.handle);
      try {
        sameAsWrong(await wrongCodeBaseline(ADMIN_FIXTURE.password20), await setup(paul.name, other.code, ADMIN_FIXTURE.password20), paul.name, "paul with E, the code of the account the entry points at");
        await alertsRaised(before, "the entry points at another account");
      } finally {
        await D.pointEntry(mac, paul.handle);
      }
      expect((await setup(other.name, other.code, ADMIN_FIXTURE.password15)).status, "nothing changed: the other account's code still works").toBeLessThan(400);
    });
  });

  // ============================================================================================================================================================
  describe("TC-CRYPT-037 the admin page leaks no identifier, name or cache", () => {
    beforeAll(sanity("TC-CRYPT-037 start"), 240_000);
    afterAll(clean("TC-CRYPT-037 end"), 120_000);

    notBuilt("TC-CRYPT-037 (a) notice", "the out-of-band notice every admin receives once per alert (REQ-CRYPT-130 item 7) and the no-notice check for a second failure in a new period need the out-of-band channel, which is not built in this build (REQ-SEC-062 item 4, decision #277 item 9)");

    /** One byte of F1's ciphertext wrong (TC-CRYPT-006): the damage is undone, with the same flip, in `finally`. */
    const damagedF1 = async (fn: (ids: { version: string; dek: string }) => Promise<void>): Promise<void> => {
      const version = w.items["F1"]?.versionId as string;
      const dek = (await a.sql("item", `select dek_id from item_versions where id = ${lit(version)}`)).trim();
      const flip = (): Promise<string> => a.sql("item", `update item_versions set body = set_byte(body, length(body) / 2, get_byte(body, length(body) / 2) # 1) where id = ${lit(version)}`);
      await flip();
      try {
        await fn({ version, dek });
      } finally {
        await flip();
      }
    };
    const hanaSearches = async (): Promise<void> => {
      w.forget();
      await w.call("hana", "claude", "brain_search", { query: canaryBody("F1"), limit: 5 });
    };

    it("TC-CRYPT-037 (a) an alert names no version: its kind, times and count, and neither F1's ID, its data key ID, a canary of F1 nor hana's handle", { timeout: 600_000 }, async () => {
      const before = (await adm.alertRows(await S.fresh("dave"))).length;
      await damagedF1(async ({ version, dek }) => {
        await hanaSearches();
        const dave = await S.fresh("dave");
        expect((await newAlerts(() => adm.alertRows(dave), (rows) => rows.length > before)).length, "one alert for the failure").toBeGreaterThan(before);
        const page = await dave.get(ADMIN_PATH.alerts);
        const hana = await w.handle("hana");
        for (const [what, s] of [["F1's ID", w.id("F1")], ["F1's version ID", version], ["F1's data key ID", dek], ["F1's canary", canaryBody("F1")], ["hana's handle", hana]] as const) {
          expect(page.html.includes(s) || page.text.includes(s), `the alerts page body does not hold ${what}`).toBe(false);
        }
      });
    });

    it("TC-CRYPT-037 (b) raise only: with the serving credentials the kind, subject or first time of an alert cannot be changed and an alert cannot be deleted", { timeout: 600_000 }, async () => {
      await damagedF1(async () => {
        await hanaSearches();
        const state = async (): Promise<string> => (await a.sql("item", "select coalesce(md5(string_agg(t::text, ',' order by t::text)), 'none') from integrity_alerts t")).trim();
        const before = await state();
        expect(before, "control: an alert exists").not.toBe("none");
        // The columns of the alert store (migration 0065): kind, subject_type, subject, operator_ref, first_at, last_at, occurrences.
        for (const stmt of ["update integrity_alerts set kind = 'other'", "update integrity_alerts set subject = 'other' where subject is not null", "update integrity_alerts set first_at = first_at - interval '1 hour'", "delete from integrity_alerts"]) {
          expect((await a.sqlAsServing(stmt)).ok, `refused: ${stmt}`).toBe(false);
        }
        expect(await state(), "the alerts are unchanged").toBe(before);
      });
    });

    it("TC-CRYPT-037 (c) headers and links: every admin page carries no-store and no-referrer, and claude's client ID URL is text, in no href, src or action", { timeout: 600_000 }, async () => {
      const d = await S.fresh("dave");
      const clientId = w.client("claude").clientId;
      const ref = await adm.refOfClient(d, clientId);
      const paths = [ADMIN_PATH.overview, ADMIN_PATH.accounts, ADMIN_PATH.accountNew, ADMIN_PATH.groups, ADMIN_PATH.scopes, ADMIN_PATH.agents, ADMIN_PATH.alerts, ADMIN_PATH.audit, ADMIN_PATH.auditHead, ADMIN_PATH.settings, ...(ref ? [ADMIN_PATH.agent(ref)] : [])];
      const attr = new RegExp(`(?:href|src|action)\\s*=\\s*["'][^"']*${clientId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`, "i");
      for (const path of paths) {
        const p = await d.get(path);
        expect(p.header("cache-control") ?? "", `${path}: Cache-Control`).toMatch(/no-store/);
        expect(p.header("referrer-policy"), `${path}: Referrer-Policy`).toBe("no-referrer");
        expect(attr.test(p.html), `${path}: the client ID URL is in no href, src or action`).toBe(false);
      }
      if (ref) expect((await d.get(ADMIN_PATH.agent(ref))).text, "the agent's page shows the client ID as text").toContain(new URL(clientId).host);
    });

    it("TC-CRYPT-037 (d) no name in a URL: a search of the account list for carol is a POST, and carol appears in no request URL", { timeout: 300_000 }, async () => {
      const d = await S.fresh("dave");
      const page = await d.get(ADMIN_PATH.accounts);
      expect(/<form[^>]*method\s*=\s*["']?post/i.test(page.html), "the account list's search form is a POST form").toBe(true);
      await adm.findByHandle(d, "carol");
      expect(d.requested.filter((u) => /carol/i.test(decodeURIComponent(u))), "carol is in no request URL the page made").toEqual([]);
    });

    it("TC-CRYPT-037 (e) kept input is not stored in the clear: the canary typed into a form that sent dave to step up is in no dump or log while the step-up is held", { timeout: 600_000 }, async () => {
      const mark = await a.markLogs();
      const canary = nameCanary("Canary-N");
      const stale = await S.notFresh("dave");
      expect(outcomeOf((await adm.createAccount(stale, canary)).out), "the post is sent to step up").toBe("stepup");
      const dumps = await a.dumps();
      const logs = await a.logs(mark);
      expect(grep(dumps.itemStore, nameForms(canary)), "the item store dump holds no canary").toEqual([]);
      expect(grep(dumps.keyring, nameForms(canary)), "the keyring dump holds no canary").toEqual([]);
      expect(grep(Buffer.from(`${logs.server}\n${logs.database}`, "utf8"), nameForms(canary)), "the application logs hold no canary").toEqual([]);
    });

    it("TC-CRYPT-037 (f) a seen mark is per admin: erin marks the alert seen and dave still sees it as not seen", { timeout: 900_000 }, async () => {
      const erin = await D.totpAccount("e37f");
      await S.makeAdmin(await S.fresh("dave"), erin.user);
      try {
        await damagedF1(async ({ version, dek }) => {
          await hanaSearches();
          // F1's own alert, by its ID: the page lists every alert of the run, and their counts, times and order change when the server writes what it counted
          // in an hour (REQ-CRYPT-130 item 8). Both people sign in first: a sign-in moves the clock, and an occurrence written after the mark is not covered by it.
          const id = await newAlerts(async () => (await a.sql("item", `select id from integrity_alerts where subject_type = 'item' and operator_ref in (${lit(version)}, ${lit(dek)}) order by last_at desc, id desc limit 1`)).trim(), (got) => got !== "");
          const db = await S.fresh("dave");
          const eb = await S.fresh(erin.user);
          const unseen = async (b: Browser): Promise<AlertCard | undefined> => (await adm.alertCards(b)).find((c) => c.unseenId === id);
          const seenTexts = async (b: Browser): Promise<string[]> => (await adm.alertCards(b)).filter((c) => c.unseenId === undefined).map((c) => c.text);
          expect(await unseen(db), "control: dave sees F1's alert, not marked").toBeDefined();
          const card = await unseen(eb);
          expect(card, "control: erin sees F1's alert, not marked").toBeDefined();
          expect(await seenTexts(eb), "control: erin has marked no alert").toEqual([]);
          await adm.markSeen(eb, id);
          expect(await unseen(eb), "erin no longer sees it as not seen").toBeUndefined();
          expect(await seenTexts(eb), "erin sees it as seen, and no other alert").toEqual([card?.text]);
          expect(await unseen(db), "dave still sees it, not marked").toBeDefined();
        });
      } finally {
        await S.unmakeAdmin("dave", [erin.handle]);
      }
    });
  });

  // ============================================================================================================================================================
  describe("TC-CRYPT-038 group and scope names stay sealed under uniqueness", () => {
    beforeAll(sanity("TC-CRYPT-038 start"), 240_000);
    afterAll(clean("TC-CRYPT-038 end"), 120_000);

    it("TC-CRYPT-038 (a) nothing derived is stored: the names, in any form and as an unkeyed hash, are in no dump, log or export (REQ-CRYPT-124)", { timeout: 600_000 }, async () => {
      const mark = await a.markLogs();
      const [groupName, scopeName] = [nameCanary("Canary-G"), nameCanary("Canary-S")];
      const d = await S.fresh("dave");
      expect((await adm.createGroup(d, groupName)).id, "the group is created").toBeDefined();
      expect((await adm.createScope(d, scopeName)).id, "the scope is created").toBeDefined();
      const forms = [...nameForms(groupName), ...nameForms(scopeName)];
      const dumps = await a.dumps();
      const logs = await a.logs(mark);
      expect(grep(dumps.itemStore, forms), "the item store dump holds neither name in any form").toEqual([]);
      expect(grep(dumps.keyring, forms), "the keyring dump holds neither name in any form").toEqual([]);
      expect(grep(Buffer.from(`${logs.server}\n${logs.database}`, "utf8"), forms), "the application logs hold neither name").toEqual([]);
      expect(grep(Buffer.from((await a.auditExport({ openDetails: true })).text, "utf8"), forms), "the audit export holds neither name").toEqual([]);
    });

    it("TC-CRYPT-038 (b) concurrent creation: two admins create names with one key form at the same moment, 20 times for groups and 20 for scopes: exactly one is created", { timeout: 3_600_000 }, async () => {
      const erin = await D.totpAccount("e38b");
      await S.makeAdmin(await S.fresh("dave"), erin.user);
      try {
        const [first, second] = ADMIN_FIXTURE.sameKeyForm;
        for (const kind of ["group", "scope"] as const) {
          for (let i = 0; i < 20; i++) {
            const tag = randomBytes(3).toString("hex");
            const [d, e] = [await S.fresh("dave"), await S.fresh(erin.user)];
            const count = async (b: Browser): Promise<number> => (kind === "group" ? await adm.groupIds(b) : await adm.scopeIds(b)).length;
            const before = await count(d);
            const make = (b: Browser, name: string): Promise<unknown> => (kind === "group" ? adm.createGroup(b, name) : adm.createScope(b, name));
            await Promise.all([make(d, `${first} ${tag}`), make(e, `${second} ${tag.toUpperCase()}`)]);
            expect((await count(await S.fresh("dave"))) - before, `${kind}, repetition ${String(i + 1)}: exactly one is created`).toBe(1);
          }
        }
      } finally {
        await S.unmakeAdmin("dave", [erin.handle]);
      }
    });

    it("TC-CRYPT-038 (c) a damaged name blocks nothing: with one byte of G-sales's sealed name changed a group named G-sales is created, the page lists both, and the alert rises", { timeout: 900_000 }, async () => {
      const sSales = w.scope("S-sales");
      const gSales = (await a.sql("item", `select group_id from scope_groups where scope_id = ${lit(sSales)}`)).trim();
      expect(gSales, "control: one group maps to S-sales").not.toBe("");
      const original = (await a.sql("item", `select encode(sealed_name, 'hex') from groups where id = ${lit(gSales)}`)).trim();
      const mid = Math.floor(original.length / 4) * 2;
      const flipped = original.slice(0, mid) + (original[mid] === "0" ? "1" : "0") + original.slice(mid + 1);
      const setName = (hex: string): Promise<string> => a.sql("item", `update groups set sealed_name = decode(${lit(hex)}, 'hex') where id = ${lit(gSales)}`);
      const before = await alertsText();
      await D.stopped();
      await setName(flipped);
      await D.started();
      let twin: string | undefined;
      try {
        const made = await adm.createGroup(await S.fresh("dave"), "G-sales");
        twin = made.id;
        expect(made.id, `a group named G-sales is created (${made.out.text.slice(0, 160)})`).toBeDefined();
        const page = await (await S.fresh("dave")).get(ADMIN_PATH.groups);
        expect(page.html, "the page lists the damaged group").toContain(gSales);
        expect(page.html, "and the new one").toContain(made.id as string);
        await alertsRaised(before, "a damaged group name");
        expect((await (await S.fresh("dave")).get(ADMIN_PATH.scope(sSales))).html, "S-sales keeps its mapping").toContain(gSales);
        expect((await w.call("bob", "claude", "brain_search", { query: "x", limit: 1 })).isError, "and its members keep their access").toBe(false);
      } finally {
        await D.stopped();
        await setName(original);
        await D.started();
        // With both names readable again two groups are called G-sales, and the harness finds a group by its name: cases after this one would change the members of either.
        if (twin !== undefined) {
          const d = await S.fresh("dave");
          await d.submit(await d.get(`${ADMIN_PATH.group(twin)}/delete`), { action: /\/delete$/ });
          expect(await adm.groupIds(d), "cleanup: the second G-sales is deleted").not.toContain(twin);
        }
      }
    });
  });
}
