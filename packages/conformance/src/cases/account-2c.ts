// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Slice 2c account cases (spec/security/conformance-cases.md section 5, built-in directory accounts): TC-AUTH-048 (the holder changes their own password), TC-AUTH-049
// (account names after sealing), TC-AUTH-047 (c3). Built-in directory mode, with storage access and clock control. Written from the spec text. The password is set
// through the test seam (`POST /__test/users/:name/password`, the seam sets the length flag), the change is made on the page of REQ-SEC-081 (`/account/password`), and the
// audit log is read as the export prints it. Not built here, each by its qualifier below: the notices at the mail sink and at the next sign-in (no mail sink in this
// harness), the admin page, the second deployment D2, and the runs that need the admin reset.
import { argon2Sync, randomBytes } from "node:crypto";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { Limits } from "../adapter.js";
import { nextSource } from "../accounts.js";
import { CONTRACT, type Browser, type Pg } from "../pages.js";
import { directoryStrings } from "../fixture.js";
import { grep, grepDirectory } from "../grep.js";
import { auditReader, type AuditRec } from "./audit-read.js";
import { shape, uniq } from "./approval-support.js";
import { AFTER_HOLD_MS, HOLD_MS, LONG_PASSWORD, dirSupport } from "./dir-support.js";
import { fixtureSanity } from "./leak.js";
import { notBuilt } from "./support.js";
import type { World } from "./world.js";

const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;
/** A PHC argon2id string for a password (the layout of the release before the upgrade stores one per account). */
export const phc = (password: string): string => {
  const salt = randomBytes(16);
  const hash = argon2Sync("argon2id", { message: Buffer.from(password), nonce: salt, parallelism: 1, tagLength: 32, memory: 19456, passes: 2 });
  return `$argon2id$v=19$m=19456,t=2,p=1$${salt.toString("base64").replace(/=+$/, "")}$${hash.toString("base64").replace(/=+$/, "")}`;
};

export function account2cCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const D = dirSupport(w);
  const { mark, since } = auditReader(a);
  let lim: Limits;
  const sfx = randomBytes(2).toString("hex");
  const via = (from: string): Record<string, string> => ({ "x-forwarded-for": from });

  const signsIn = async (user: string, password: string, o: { factor?: "totp" | "none" } = {}): Promise<boolean> => acc.signedIn((await acc.signIn(user, { password, ...(o.factor ? { factor: o.factor } : {}) })).browser);
  /** erin of the 048 setup: a TOTP factor, recovery codes kept, the password P0 of 20 code points set through the seam, the clock past the hold. */
  const erin = async (prefix = "e48"): Promise<{ user: string; handle: string; p0: string }> => {
    const t = await D.totpAccount(prefix);
    const p0 = LONG_PASSWORD("zero-padding-x");
    await a.setPassword(t.user, p0);
    await D.jump(AFTER_HOLD_MS);
    return { user: t.user, handle: t.handle, p0 };
  };
  /** A page session of the person, made with the password and a code (the freshness window starts). */
  const session = async (user: string, password: string): Promise<Browser> => {
    const s = await acc.signIn(user, { password });
    expect(await acc.signedIn(s.browser), `${user} signs in`).toBe(true);
    return s.browser;
  };
  const change = (b: Browser, current: string, next: string, extra: [string, string][] = []) => acc.changePassword(b, { current, next, extra });
  const changeRecords = async (m: number, handle: string): Promise<AuditRec[]> =>
    (await since(m)).filter((r) => r.action === "account.password_change" && r.refs.some(([t, id, role]) => t === "person" && id === handle && role === "subject"));
  const exportText = async (): Promise<Buffer> => Buffer.from(await a.sql("item", "select row_to_json(r)::text from audit_records r"), "utf8");

  describe("slice 2c account cases", () => {
    beforeEach(() => {
      a.accounts.waitsOut = true;
    });
    afterEach(() => {
      a.accounts.waitsOut = true;
    });
    beforeAll(async () => {
      await w.ensure();
      await a.resetTime();
      w.forget();
      lim = await a.limits();
      await fixtureSanity(w, "start");
    }, 240_000);

    // ---- TC-AUTH-048 ------------------------------------------------------------------------------------------------------------------------

    it("TC-AUTH-048 (a) accepted: the new password signs in, the old does not, the other session ends, one record, no password in the export", { timeout: 600_000 }, async () => {
      const { user, handle, p0 } = await erin();
      const p1 = LONG_PASSWORD("one");
      const other = await session(user, p0);
      const token = await w.token(user, "claude").catch(() => undefined);
      const mine = await session(user, p0);
      const m = await mark();
      const logMark = await a.markLogs();
      const out = await change(mine, p0, p1);
      expect(out.offered, "the password page offers the change").toBe(true);
      expect(await acc.signedIn(mine), "the session that made the change goes on").toBe(true);
      expect(await acc.signedIn(other), "her other page session is refused at its next use").toBe(false);
      if (token !== undefined) expect((await w.callWith(token, "brain_list_scopes")).http, "her access token in ctx(erin, claude) is refused at its next use").toBe(401);
      await D.expectLikeWrongPassword("P0 with a later code", user, { password: p0 });
      expect(await signsIn(user, p1), "P1 with a later code signs her in").toBe(true);
      const recs = await changeRecords(m, handle);
      expect(recs, "export holds one account.password_change record").toHaveLength(1);
      expect(recs[0]?.attrs["cause"], "with cause holder").toBe("holder");
      // TC-AUD-004 (REQ-AUD-070): actor kind person, the actor the holder, `cause` the only attribute, no counts, and the record names no password, hash or length.
      expect(recs[0]?.actorKind, "TC-AUD-004: actor kind person").toBe("person");
      expect(Object.keys(recs[0]?.attrs ?? {}), "TC-AUD-004: cause is the only attribute").toEqual(["cause"]);
      expect(grep(await exportText(), [p0, p1, user]), "Grep of the export for P0, P1 and the account name passes").toEqual([]);
      // TC-CRYPT-011 (directory mode): the logs and the server's messages during a password change hold no directory string and no password the run used.
      const logs = await a.logs(logMark);
      const text = Buffer.from(`${logs.server}\n${logs.database}`, "utf8");
      expect(grep(text, [p0, p1]), "TC-CRYPT-011: no password in any log").toEqual([]);
      expect(grepDirectory(text, directoryStrings([user, "alice", "carol", "erin"], ["G-fin", "G-sales"])), "TC-CRYPT-011: no directory string in any log").toEqual([]);
    });
    notBuilt("TC-AUTH-048 (a) notices", "the notice of the change at the mail sink, and at the next sign-in where no channel is configured, need a mail sink and a notice reader the harness does not have yet (REQ-SEC-081 item 6)");

    it("TC-AUTH-048 (b) not fresh: sent more than 10 minutes after the last verification it changes nothing and writes no record", { timeout: 300_000 }, async () => {
      const { user, handle, p0 } = await erin();
      const b = await session(user, p0);
      await D.jump(11 * 60 * 1000);
      const m = await mark();
      await change(b, p0, LONG_PASSWORD("one"));
      expect(await changeRecords(m, handle), "no record").toHaveLength(0);
      expect(await signsIn(user, p0), "P0 still signs her in").toBe(true);
    });

    it("TC-AUTH-048 (c) wrong current password: each refused, the wait applies to the sign-in, the cap disables the password", { timeout: 900_000 }, async () => {
      const { user, handle, p0 } = await erin();
      acc.waitsOut = false;
      const b = await session(user, p0);
      const m = await mark();
      for (let i = 0; i < lim.N; i++) await change(b, `wrong-${i}-${uniq("c")}`, LONG_PASSWORD("x"));
      const other = await acc.signIn(user, { password: p0, headers: via(nextSource()), factor: "none" });
      expect(await acc.signedIn(other.browser), "a sign-in with P0 from another source is refused until the wait has passed").toBe(false);
      await change(b, p0, LONG_PASSWORD("two"));
      expect(await changeRecords(m, handle), "a change with the correct current password sent during the wait is refused without checking").toHaveLength(0);
      await D.jump((lim.longestWaitSeconds + 1) * 1000);
      expect(await signsIn(user, p0), "after the wait P0 signs in: nothing changed").toBe(true);
      for (let i = 0; i < lim.L; i++) {
        const s = await session(user, p0).catch(() => undefined);
        if (s === undefined) break;
        await change(s, `wrong-${i}-${uniq("c")}`, LONG_PASSWORD("x"));
        await D.jump((lim.longestWaitSeconds + 1) * 1000);
      }
      const recs = (await since(m)).filter((r) => r.action === "account.password_disable" && r.refs.some(([t, id]) => t === "person" && id === handle));
      expect(recs.length, "after L consecutive failures password sign-in is disabled with an account.password_disable record").toBeGreaterThanOrEqual(1);
      const r = await a.operator("reenable", ["--user", user]);
      expect(r.code, `the operator re-enables it: ${r.stderr.slice(0, 160)}`).toBe(0);
    });

    it("TC-AUTH-048 (d) a recovery session cannot change the password", { timeout: 600_000 }, async () => {
      const { user, handle, p0 } = await erin();
      const rec = await acc.signIn(user, { password: p0, factor: "recovery" });
      const m = await mark();
      await change(rec.browser, p0, LONG_PASSWORD("one"));
      expect(await changeRecords(m, handle), "no change was made").toHaveLength(0);
      await D.jump(60_000);
      expect(await signsIn(user, p0), "P0 still signs her in").toBe(true);
    });
    notBuilt("TC-AUTH-048 (d) binding session", "the second half of (d) uses the binding session after an admin reset, which the server does not offer in this build (REQ-SEC-076 item 3, slice 3)");

    it("TC-AUTH-048 (e) hold after a recovery: refused before r + H, accepted after with a fresh verification", { timeout: 900_000 }, async () => {
      const { user, handle, p0 } = await erin();
      const rec = await acc.signIn(user, { password: p0, factor: "recovery" });
      await acc.enrolTotp(rec.browser, user);
      await acc.settle(user);
      const m = await mark();
      const held = await session(user, p0);
      const refused = await change(held, p0, LONG_PASSWORD("one"));
      expect(await changeRecords(m, handle), "refused before r + H").toHaveLength(0);
      expect(refused.page.text, "the page says when the hold ends").toMatch(/hold|until|after|\d{1,2}:\d{2}/i);
      await D.jump(AFTER_HOLD_MS);
      const p1 = LONG_PASSWORD("two");
      await change(await session(user, p0), p0, p1);
      expect(await signsIn(user, p1), "after r + H, with a fresh verification, the change is accepted").toBe(true);
    });
    notBuilt("TC-AUTH-048 (e) passkey run", "the further run signs in with the password and a passkey bound at setup; the passkey sign-in step is a known skip where the server does not offer it (REQ-SEC-074 item 8)");

    it("TC-AUTH-048 (f) hold after a first binding with the password alone: refused before b + H and the freshness window is not held", { timeout: 900_000 }, async () => {
      const user = uniq("e48f");
      const a0 = LONG_PASSWORD("alice-zero");
      await a.addUser({ username: user, password: a0, groups: [] });
      const first = await acc.signIn(user, { password: a0, factor: "none" });
      await acc.enrolTotp(first.browser, user);
      await acc.settle(user);
      const m = await mark();
      const second = await session(user, a0);
      const refused = await change(second, a0, LONG_PASSWORD("one"));
      expect(refused.page.text, "the page says when the hold ends").toMatch(/hold|until|after|\d{1,2}:\d{2}/i);
      expect(await changeRecords(m, await w.handle(user)), "nothing changed before b + H").toHaveLength(0);
      const factors = await second.get("/account/factors");
      const regenerate = await second.submit(factors, { action: /recovery/ }).catch(() => undefined);
      expect(regenerate?.status ?? 500, "a new set of recovery codes is issued at once (the hold does not touch the freshness window)").toBeLessThan(400);
      await D.jump(AFTER_HOLD_MS);
      const p1 = LONG_PASSWORD("two");
      await change(await session(user, a0), a0, p1);
      expect(await signsIn(user, p1), "after b + H, with a fresh verification, the change is accepted").toBe(true);
    });
    notBuilt("TC-AUTH-048 (f) passkey run and notice", "the second part of (f) binds a passkey in a fresh session and the notice of the binding is read at the mail sink; the passkey sign-in step is a known skip (REQ-SEC-074 item 8) and the harness has no mail sink");

    it("TC-AUTH-048 (g) cross-user: added fields naming another account change nothing of hers", { timeout: 600_000 }, async () => {
      const { user, p0 } = await erin();
      const victim = await erin("e48v");
      const b = await session(user, p0);
      const names = ["person", "person_handle", "handle", "account", "username", "user", "name", "factor", "factor_id", "subject"];
      const extra: [string, string][] = names.flatMap((n) => [[n, victim.handle] as [string, string], [n, victim.user] as [string, string]]);
      await change(b, p0, LONG_PASSWORD("one"), extra);
      expect(await signsIn(victim.user, victim.p0), "the other account's password and code still sign it in").toBe(true);
    });

    it("TC-AUTH-048 (h) wrong channels: a GET, no anti-CSRF token and a wrong one change nothing; the page carries its protections", { timeout: 600_000 }, async () => {
      const { user, p0 } = await erin();
      const b = await session(user, p0);
      const page = await b.get("/account/password");
      expect(page.header("cache-control") ?? "", "Cache-Control: no-store").toMatch(/no-store/);
      expect((page.header("x-frame-options") ?? "").toUpperCase(), "X-Frame-Options: DENY").toBe("DENY");
      expect(page.header("content-security-policy") ?? "", "frame-ancestors 'none'").toMatch(/frame-ancestors 'none'/);
      const p1 = LONG_PASSWORD("one");
      await b.get(`/account/password?current=${encodeURIComponent(p0)}&new=${encodeURIComponent(p1)}&current_password=${encodeURIComponent(p0)}&new_password=${encodeURIComponent(p1)}`);
      const form = page.forms().find((f) => f.fields.some(([n]) => /^new/i.test(n)));
      const csrfField = form?.fields.find(([n]) => /csrf|token/i.test(n))?.[0];
      if (form && csrfField) {
        const nameCur = form.fields.find(([n]) => /^current/i.test(n))?.[0] ?? "current_password";
        const nameNew = form.fields.find(([n]) => /^new/i.test(n))?.[0] ?? "new_password";
        for (const value of ["", "not-the-token"]) await b.submitForm(page, form, { [csrfField]: value, [nameCur]: p0, [nameNew]: p1 }, []);
      }
      expect(await signsIn(user, p0), "P0 still signs her in").toBe(true);
      const noSession = await acc.newBrowser().get("/account/password");
      expect(noSession.forms().some((f) => f.fields.some(([n]) => /^new/i.test(n))), "with no session the page offers no change").toBe(false);
    });
    notBuilt("TC-AUTH-048 (h) tokens", "the change sent with an access token, with a device token alone and the check of tool results for a password URL need a device token the 2b build does not issue to a scratch account (the device-token clauses are known skips)");

    it("TC-AUTH-048 (i) new password rules: 9 code points accepted with a factor, 7 refused, the account name and a shipped list entry refused", { timeout: 900_000 }, async () => {
      const results: Record<string, boolean> = {};
      for (const label of ["nine", "seven", "name", "shipped"] as const) {
        const e = await erin("e48i");
        const next = { nine: "ninechars", seven: "sev-7xz", name: e.user.toUpperCase(), shipped: "password123456" }[label];
        const m = await mark();
        await change(await session(e.user, e.p0), e.p0, next);
        results[label] = (await changeRecords(m, e.handle)).length === 1;
      }
      expect(results["nine"], "P9 is accepted, because erin has an active factor").toBe(true);
      expect(results["seven"], "7 code points are refused").toBe(false);
      expect(results["name"], "the account name in upper case is refused with the blocklist reason").toBe(false);
      expect(results["shipped"], "an entry of the shipped list is refused").toBe(false);
    });
    notBuilt("TC-AUTH-048 (i) operator list", "an entry of the operator's local list is refused: the harness cannot write the server's local list (no seam route, REQ-SEC-064)");

    it("TC-AUTH-048 (j) stale length: after changing to P9 the removal of the only factor asks for a password of 15 code points", { timeout: 900_000 }, async () => {
      const { user, p0 } = await erin("e48j");
      await change(await session(user, p0), p0, "ninechars");
      expect(await signsIn(user, "ninechars"), "P9 is the password").toBe(true);
      const fresh = await session(user, "ninechars");
      const removal = await acc.removalPage(fresh, await fresh.get("/account/factors"), "totp");
      expect(removal, "the factors page offers the removal").toBeDefined();
      await fresh.submit(removal as NonNullable<typeof removal>, { action: /remove/ }).catch(() => undefined);
      expect((await acc.signIn(user, { password: "ninechars" })).askedForCode, "without a new password the removal is refused and the factor stays bound").toBe(true);
    });

    it("TC-AUTH-048 (j2) removal, then a shorter password: the change to P9 is refused with the length reason and P1 is accepted", { timeout: 900_000 }, async () => {
      const { user, handle, p0 } = await erin("e48k");
      const b = await session(user, p0);
      const removal = await acc.removalPage(b, await b.get("/account/factors"), "totp");
      expect(removal, "the factors page offers the removal").toBeDefined();
      await b.submit(removal as NonNullable<typeof removal>, { action: /remove/ });
      const m = await mark();
      await change(b, p0, "ninechars");
      expect(await changeRecords(m, handle), "refused with the length reason: nothing changed").toHaveLength(0);
      expect(await signsIn(user, p0, { factor: "none" }), "P0 alone still signs her in").toBe(true);
      await change(b, p0, LONG_PASSWORD("one"));
      expect((await changeRecords(m, handle)).length, "the change to P1 in that session is accepted").toBe(1);
    });

    it("TC-AUTH-048 (k) disabled password sign-in: the change is refused without checking until the account is re-enabled", { timeout: 900_000 }, async () => {
      const { user, handle, p0 } = await erin("e48l");
      const mine = await session(user, p0);
      for (let i = 0; i < lim.L; i++) {
        await acc.signIn(user, { password: `wrong-${i}-${uniq("k")}`, factor: "none", headers: via(nextSource()) });
        await D.jump((lim.longestWaitSeconds + 1) * 1000);
      }
      const m = await mark();
      await change(mine, p0, LONG_PASSWORD("one"));
      expect(await changeRecords(m, handle), "refused without checking, nothing changed").toHaveLength(0);
      expect(await signsIn(user, p0), "password sign-in stays disabled").toBe(false);
      expect((await a.operator("reenable", ["--user", user])).code).toBe(0);
      const p1 = LONG_PASSWORD("two");
      await change(await session(user, p0), p0, p1);
      expect(await signsIn(user, p1), "after the re-enable the change is accepted with a fresh verification").toBe(true);
    });

    it("TC-AUTH-048 (l) parallel changes: at most one of P1 and P2 takes effect, her record opens, one record per change", { timeout: 1_800_000 }, async () => {
      const { user, handle, p0 } = await erin("e48m");
      for (let rep = 0; rep < 20; rep++) {
        const p1 = LONG_PASSWORD("p1");
        const p2 = LONG_PASSWORD("p2");
        const s1 = await session(user, p0);
        const s2 = await session(user, p0);
        const m = await mark();
        await Promise.all([change(s1, p0, p1), change(s2, p0, p2)]);
        const applied = (await changeRecords(m, handle)).length;
        const who = [(await signsIn(user, p1)) ? "p1" : "", (await signsIn(user, p2)) ? "p2" : "", (await signsIn(user, p0)) ? "p0" : ""].filter((x) => x !== "");
        expect(applied, `repetition ${rep}: at most one change took effect`).toBeLessThanOrEqual(1);
        expect(who, `repetition ${rep}: exactly one password signs her in (her record opens)`).toHaveLength(1);
        await a.setPassword(user, p0);
        await D.jump((lim.longestWaitSeconds + 1) * 1000);
      }
    });

    notBuilt("TC-AUTH-048 (m) other deployments", "a page session cookie of an account of D2 sent to D1 needs the second deployment D2 (REQ-PRIN-002) and an external identity provider deployment; the run has one deployment");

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
      const wrong: Pg = await D.wrongPassword(user);
      expect(shape(after, [user]) === shape(wrong, [user]), "the response of a wrong password").toBe(true);
    });
    notBuilt("TC-AUTH-048 (n) one form", "the 20 timed sign-ins around the commit apply where the server asks for the password and the code in one form; this server asks in two steps");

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
      for (const typed of [`ERIN${sfx}`, `erin${sfx} `, fullwidth(erinName)]) {
        const s = await acc.signIn(erinName, { username: typed, password: D.pwOf(erinName) });
        expect(await acc.signedIn(s.browser), `typing ${JSON.stringify(typed)} signs into the account`).toBe(true);
      }
      const jose = await mk(`josé${sfx}`);
      for (const typed of [`José${sfx}`, `JOSÉ${sfx}`]) {
        const s = await acc.signIn(jose, { username: typed, password: D.pwOf(jose) });
        expect(await acc.signedIn(s.browser), `typing ${JSON.stringify(typed)} signs into the josé account`).toBe(true);
      }
      const iota = `ΐ${sfx}`;
      await a.addUser({ username: iota, password: D.pwOf("iota"), groups: [] });
      await expect(a.addUser({ username: `Ϊ́${sfx}`, password: D.pwOf("iota"), groups: [] }), "the canonical equivalent is refused").rejects.toThrow();
      expect(await acc.signedIn((await acc.signIn(iota, { username: `Ϊ́${sfx}`, password: D.pwOf("iota"), factor: "none" })).browser), "the ΐ account signs in typing Ϊ́").toBe(true);
      // One counter for every spelling: N wrong passwords spread over the spellings and sources, then the correct one from a fresh source is refused by the wait.
      acc.waitsOut = false;
      const spellings = [erinName, `ERIN${sfx}`, `erin${sfx} `];
      for (let i = 0; i < lim.N; i++) await acc.signIn(erinName, { username: spellings[i % spellings.length] as string, password: `wrong-${i}-${uniq("a")}`, factor: "none", headers: via(nextSource()) });
      const fresh = await acc.signIn(erinName, { password: D.pwOf(erinName), headers: via(nextSource()), factor: "none" });
      expect(await acc.signedIn(fresh.browser), "refused by the wait: one counter for every spelling").toBe(false);
      acc.waitsOut = true;
    });

    it("TC-AUTH-049 (b) no plaintext path: a name and hash added outside a sealed record sign no one in", { timeout: 1_200_000 }, async () => {
      const q = LONG_PASSWORD("attacker");
      const victim = await erin("a49b");
      const hash = phc(q);
      const qNotAccepted = async (): Promise<void> => {
        expect(await signsIn(victim.user, q, { factor: "none" }), "Q signs no one in").toBe(false);
        await D.expectLikeWrongPassword("Q for her", victim.user, { password: q });
      };
      const run = async (label: string, sql: string, check: () => Promise<void>): Promise<void> => {
        await D.stopped();
        const m = await mark();
        try {
          await a.sql("item", sql);
        } finally {
          await D.started();
        }
        await check();
        const upgrades = (await since(m)).filter((r) => r.action === "deployment.upgrade");
        expect(upgrades, `${label}: the server serves and writes no second deployment.upgrade record`).toHaveLength(0);
        expect(await signsIn(victim.user, victim.p0), `${label}: her own password and code sign her in`).toBe(true);
      };
      await run(
        "run 1 (the earlier layout, columns on users)",
        `alter table users add column if not exists username text; alter table users add column if not exists password_hash text; update users set username = ${lit(victim.user)}, password_hash = ${lit(hash)} where person_id = (select id from persons where person_handle = ${lit(victim.handle)})`,
        qNotAccepted,
      );
      await run("run 2 (a new table)", `create table if not exists legacy_accounts (username text, password_hash text, is_admin boolean); insert into legacy_accounts values (${lit(victim.user)}, ${lit(hash)}, false)`, qNotAccepted);
      await run(
        "run 3 (a new admin row)",
        `with p as (insert into persons (person_handle) values (${lit(`hndl_mallory_${randomBytes(6).toString("hex")}`)}) returning id) insert into users (person_id, username, password_hash, is_admin) select id, ${lit(`mallory${sfx}`)}, ${lit(hash)}, true from p`,
        async () => {
          const mallory = await acc.signIn(`mallory${sfx}`, { password: q, factor: "none" });
          expect(await acc.signedIn(mallory.browser), "Q signs no one in as mallory").toBe(false);
          D.expectSameResponse(mallory.page, await D.unknownName(`mallory${sfx}`, q), "the response for an unknown name");
        },
      );
    });
    notBuilt("TC-AUTH-049 (b) admin page", "the admin page listing the mallory row as unreadable with its admin role, and the integrity alert, need the admin page (slice 3)");

    it("TC-AUTH-049 (c) uniform responses: unknown name, wrong password, a changed record, a wait and carol's name with frank's password", { timeout: 900_000 }, async () => {
      const e = await erin("a49c");
      const wrong = await D.wrongPassword(e.user);
      const unknown = await D.unknownName(e.user);
      const row = await D.copyRow(e.handle);
      let flipped: Pg;
      try {
        await D.stopped();
        await D.flipByte(e.handle);
        await D.started();
        flipped = (await acc.signIn(e.user, { password: e.p0 })).page;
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
      await D.jump((lim.longestWaitSeconds + 1) * 1000);
      for (const [label, p] of [["an unknown account name", unknown], ["a changed record", flipped], ["a wait", during]] as const) D.expectSameResponse(p, wrong, `${label} answers like a wrong password`);
      const carol = await w.handle("carol");
      const frank = await w.handle("frank");
      const entry = await D.entryOf(carol);
      await D.pointEntry(entry, frank);
      try {
        const redirected = (await acc.signIn("carol", { password: D.pwOf("frank"), factor: "none" })).page;
        D.expectSameResponse(redirected, unknown, "carol's name with frank's password answers like an unknown name");
      } finally {
        await D.pointEntry(entry, carol);
      }
    });
    notBuilt("TC-AUTH-049 (c) alert", "the integrity alert for erin's record and for carol's entry is read on the admin page (slice 3)");
    notBuilt("TC-AUTH-049 (d)", "personal-data erasure is not built (slice 5); the case applies to a server that offers it");

    // ---- TC-AUTH-047 (c3) ---------------------------------------------------------------------------------------------------------------------

    it("TC-AUTH-047 (c3) password-only session: a step-up in a session that signed in with the password alone does not allow the change during the hold", { timeout: 900_000 }, async () => {
      const user = uniq("e47c3");
      const a0 = LONG_PASSWORD("alice-zero");
      await a.addUser({ username: user, password: a0, groups: [] });
      const s1 = await acc.signIn(user, { password: a0, factor: "none" });
      await acc.enrolTotp(s1.browser, user);
      await D.jump(HOLD_MS + 120_000);
      expect(await acc.signedIn(s1.browser), "S1 stays open past b + H (if the test configuration ends it first, the run is not applicable)").toBe(true);
      await acc.settle(user);
      await acc.stepUpTotp(s1.browser, user);
      const m = await mark();
      await change(s1.browser, a0, LONG_PASSWORD("one"));
      expect(await changeRecords(m, await w.handle(user)), "refused: S1's sign-in used the password alone").toHaveLength(0);
      const p1 = LONG_PASSWORD("two");
      await change(await session(user, a0), a0, p1);
      expect(await signsIn(user, p1), "S2, a sign-in with the password and a code, makes the same change").toBe(true);
    });
  });
}
