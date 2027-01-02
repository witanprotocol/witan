// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Slice 3 admin page cases (spec/security/conformance-cases.md section 5, TC-AUTH-050 to 057, and TC-AUTH-060 of alpha.2), built-in directory mode. Written from the spec text. dave, erin and the
// other people of the spec are scratch accounts where a case changes their roles, so a run leaves the fixture as it found it; every role, group, scope, grant and setup
// code is made on the admin page and the setup page, and never through the seam (Kai M5). Waits, holds and lifetimes use the test build's short values (`/__test/limits`).
//
// Two places where the harness accepts what the spec leaves open, so that the case passes a server that follows either reading: a held session (REQ-SEC-077 item 4) that
// posts a fresh-only action is "refused at once or sent to step up, the window not started" (TC-AUTH-050), and no setup code is checked at the mail sink, because this build
// has no out-of-band channel (REQ-SEC-062 item 4: the clause is the expected failure listed in `expected-failures.txt`).
import { randomBytes } from "node:crypto";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { ADMIN_FORM, ADMIN_PATH, SETUP_CODE, accountActionPattern, cellOverrides, outcomeOf, type Outcome } from "../admin-driver.js";
import { nextSource } from "../accounts.js";
import { ADMIN_FIXTURE, FIXTURE_AGENT_GRANTS } from "../fixture.js";
import { decodeEntities } from "../forms.js";
import { CONTRACT, type Browser, type Pg } from "../pages.js";
import { shape, stepUpAccepted, uniq } from "./approval-support.js";
import { adminSupport, UNREADABLE_WORDS } from "./admin-support.js";
import type { AuditRec } from "./audit-read.js";
import { PageReader, type Inspected } from "../page-inspect.js";
import { fixtureSanity, getItem, randomId } from "./leak.js";
import { newPageAlerts, notBuilt } from "./support.js";
import { expectNxEq, type World } from "./world.js";

const REFUSED_OR_STEPUP: Outcome[] = ["stepup", "held"];
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/** A well-formed code that no account holds. */
const randomCode = (): string => {
  const c = [...randomBytes(16)].map((b) => CROCKFORD[b % 32]).join("");
  return `${c.slice(0, 4)}-${c.slice(4, 8)}-${c.slice(8, 12)}-${c.slice(12)}`;
};
const setCookies = (p: Pg): string[] => p.trail.flatMap((t) => t.headers.filter(([k]) => k === "set-cookie").map(([, v]) => v));

export function adminAuthCases(w: World): void {
  const S = adminSupport(w);
  const { a, acc, adm, D } = S;
  const sfx = randomBytes(2).toString("hex");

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
  const daveHandle = (): Promise<string> => w.handle("dave");
  /**
   * Sets an entry back to `new` the way the server does (REQ-PRIN-022): its metadata document names another redirect origin and the server fetches it
   * on the next sign-in. The fixture's own document is served again afterwards. Used to leave newbie as the fixture sanity check expects it.
   */
  /** Sets claude's grants back to the fixture's through the admin page (fresh), and takes away the cells the cases of TC-AUTH-054 add. */
  const restoreClaude = async (): Promise<void> => {
    const cells: Record<string, "allow" | "deny" | "unset"> = { [`${w.scope("S-fin")}:reject`]: "unset" };
    for (const g of FIXTURE_AGENT_GRANTS["claude"] ?? []) for (const act of g.actions) cells[`${g.selector}:${act}`] = g.effect === "deny" ? "deny" : "allow";
    const r = await adm.setAccess(await S.fresh("dave"), await entryOf(await S.fresh("dave"), "claude"), cells);
    expect(["ok", "stale"], "claude's fixture grants are set back").toContain(outcomeOf(r.out));
  };
  /**
   * Takes loopy back to the fixture's entry after a case approved it: `new`, no grants of its own (TC-AUTH-016 reads its page later). By the seam and not by a reset
   * (`resetEntry`), which would leave the entry with a note and a record of what it was before. Runs also where the case failed midway: nothing approved is no error.
   */
  const restoreLoopy = async (): Promise<void> => {
    await a.setAgentStatus(w.client("loopy").clientId, "new");
    await dropGrants("loopy");
    w.forget();
  };
  /** Removes, by the seam, every grant stored for the agent. */
  const dropGrants = async (agent: "newbie" | "claude" | "loopy"): Promise<void> => {
    const id = w.client(agent).clientId;
    const grants = (await a.sql("item", `select id from agent_grants where client_id = '${id.replace(/'/g, "''")}'`)).split("\n").map((x) => x.trim()).filter((x) => x !== "");
    for (const g of grants) await a.removeGrant(id, g);
  };
  const resetEntry = async (agent: "newbie" | "claude"): Promise<void> => {
    await documentGainsOtherOrigin(agent);
    // The fixture's document is served again and fetched at once, as reapproveClaude does: its hosts differ from the entry's, so the entry is reset
    // a second time, back to its own host (A2) and still `new`. Otherwise the entry keeps the other origin (A4, no preset), and the first sign-in of
    // the next case through the agent resets it, undoing that case's approval.
    w.serveClientDocument(agent, { redirectUris: [w.client(agent).redirectUri] });
    await D.jump(48 * 3600 * 1000);
    await a.signIn("alice", w.client(agent));
    await a.resetTime();
    await dropGrants(agent); // a deny on `private` the case set, which a reset keeps (REQ-PRIN-022)
    w.forget();
  };
  /**
   * The agent's metadata document gains a redirect URI on another origin and the server fetches it: past the cache lifetime of the fetched document,
   * at alice's next sign-in through the agent, whose redemption resets the entry (REQ-PRIN-022; as TC-AUTH-032's third run). The clock is set back after.
   * Each call names an origin of its own, so the hosts differ from the entry's stored ones every time. Returns that origin's host.
   */
  const documentGainsOtherOrigin = async (agent: "newbie" | "claude"): Promise<string> => {
    const host = `other${uniq("")}.example.test`;
    w.serveClientDocument(agent, { redirectUris: [w.client(agent).redirectUri, `https://${host}/cb`] });
    await D.jump(48 * 3600 * 1000);
    await a.signIn("alice", w.client(agent));
    await a.resetTime();
    w.forget();
    return host;
  };
  const hostOf = (agent: "claude" | "newbie" | "loopy" | "chatgpt"): string => new URL(w.client(agent).clientId).host;
  const entryOf = async (b: Browser, agent: "claude" | "newbie" | "loopy" | "chatgpt"): Promise<string> => {
    const r = await adm.refOfClient(b, w.client(agent).clientId);
    expect(r, `the agents page lists ${agent}`).toBeDefined();
    return r as string;
  };
  /** A scratch account with a TOTP factor and its recovery codes kept, made an administrator by dave on the admin page. */
  const scratchAdmin = async (prefix: string): Promise<{ user: string; handle: string; password: string }> => {
    const t = await D.totpAccount(prefix);
    await S.makeAdmin(await S.fresh("dave"), t.user);
    return t;
  };
  /** The account recovers with a recovery code and binds a new TOTP factor in the recovery session: the factor is held (REQ-SEC-077 item 4). Returns the browser signed in with the new factor. */
  const heldSession = async (user: string): Promise<Browser> => {
    const rec = await acc.signIn(user, { factor: "recovery" });
    expect(await acc.recoveryLive(rec.browser), `${user} starts a recovery session`).toBe(true);
    await acc.enrolTotp(rec.browser, user, { base: "/recover" });
    const s = await acc.signIn(user, { factor: "totp" });
    expect(await acc.signedIn(s.browser), `${user} signs in with a code of the new factor`).toBe(true);
    return s.browser;
  };
  /** A setup page request from a browser of its own (a client address of its own). */
  const setup = (name: string, code: string, password: string, o: { again?: string; extra?: [string, string][] } = {}): Promise<Pg> => adm.setup(acc.newBrowser(), name, code, password, o);
  /** dave, fresh, creates the account `prefix...`: the account, its handle and the code shown once. */
  const created = async (prefix: string, o: { groupIds?: string[] } = {}): Promise<{ name: string; handle: string; code: string; d: Browser; out: Pg }> => {
    const d = await S.fresh("dave");
    const name = uniq(prefix);
    const r = await adm.createAccount(d, name, o);
    expect(r.out.status, `${name} is created (${r.out.text.slice(0, 200)})`).toBe(200);
    expect(r.code, "the response shows a setup code").toBeDefined();
    return { name, handle: await w.handle(name), code: r.code as string, d, out: r.out };
  };
  const signsInWith = async (name: string, password: string): Promise<boolean> => acc.signedIn((await acc.signIn(name, { password, factor: "none" })).browser);
  const waitOut = async (): Promise<void> => D.jump(((await S.limits()).longestWaitSeconds + 1) * 1000);

  // ============================================================================================================================================================
  describe("TC-AUTH-050 actions against admins need the freshness window", () => {
    beforeAll(sanity("TC-AUTH-050 start"), 240_000);
    afterAll(clean("TC-AUTH-050 end"), 120_000);

    it("TC-AUTH-050 held session: actions against admins change nothing, the others apply (REQ-SEC-048, 077 item 4, 082, REQ-PRIN-031)", async () => {
      // Setup: dave, fresh, makes erin an administrator; erin binds TOTP, the clock passes Hb, she recovers and binds a new, held factor.
      const erin = await D.totpAccount("e50");
      const d0 = await S.fresh("dave");
      const erinHandle = await S.makeAdmin(d0, erin.user);
      await D.jump((await S.holds()).afterFirst);
      const held = await heldSession(erin.user);
      const dHandle = await daveHandle();
      const carolHandle = await w.handle("carol");
      const dBrowser = await S.fresh("dave"); // dave's own session, to prove that nothing of his ends
      const m = await S.mark();

      // The four actions against admins and stewards: each its own POST.
      const attempts: [string, Pg][] = [
        ["revoke every session of dave", (await adm.revokeSessions(held, dHandle)).out],
        ["disable dave", (await adm.turnOff(held, dHandle)).out],
        ["remove dave's admin role", (await S.saveRoles(held, dHandle, false)).out],
        ["remove carol's steward role on S-fin", (await adm.removeSteward(held, w.scope("S-fin"), carolHandle)).out],
      ];
      for (const [what, out] of attempts) expect(REFUSED_OR_STEPUP, `erin's held session: ${what} is refused or sent to step up (${outcomeOf(out)})`).toContain(outcomeOf(out));
      // A step-up does not start the window while the hold lasts: the same action, again, is still refused.
      await acc.stepUpTotp(held, erin.user).then(stepUpAccepted, () => false);
      expect(REFUSED_OR_STEPUP, "after a step-up the hold still refuses a fresh-only action").toContain(outcomeOf((await adm.turnOff(held, dHandle)).out));
      expect(await S.actionsSince(m), "nothing was written for the four refused actions").toEqual([]);
      expect((await dBrowser.get(ADMIN_PATH.overview)).status, "dave's own session and role are unchanged").toBe(200);
      expect(await S.canOpenAdmin("dave"), "dave signs in and acts as before").toBe(true);
      expect(await acc.signedIn((await acc.signIn("carol", { factor: "totp" })).browser), "carol's account is unchanged").toBe(true);

      // The two actions that do not need the window: bob's sessions end, newbie is blocked.
      const bobToken = await w.token("bob", "claude");
      const bobBrowser = (await acc.signIn("bob", { factor: "none" })).browser;
      const bobHandle = await w.handle("bob");
      const newbieRef = await entryOf(held, "newbie");
      const m2 = await S.mark();
      expect(outcomeOf((await adm.revokeSessions(held, bobHandle)).out), "revoking a member's sessions needs no fresh window").toBe("ok");
      expect(outcomeOf((await adm.block(held, newbieRef)).out), "blocking an agent needs no fresh window").toBe("ok");
      expect((await w.callWith(bobToken, "brain_search", { query: "x" })).http, "bob's next request in ctx(bob, claude) is refused").toBe(401);
      expect(await acc.signedIn(bobBrowser), "bob's page session is refused").toBe(false);
      const after = await S.since(m2);
      const revoke = after.find((r) => r.action === "account.sessions_revoke");
      expect(revoke && S.refOf(revoke, "person", "subject"), "export holds account.sessions_revoke for bob").toBe(bobHandle);
      expect(revoke?.actor, "with erin as actor").toBe(erinHandle);
      const block = after.find((r) => r.action === "agent.status");
      expect(block?.attrs["change"], "export holds agent.status change block").toBe("block");
      expect(block?.attrs["status"], "with status blocked").toBe("blocked");
      expect(block?.actor, "with erin as actor").toBe(erinHandle);
      // Restore: newbie is `new` again (an unblock needs the window, so dave does it).
      await adm.unblock(await S.fresh("dave"), newbieRef);
      await S.unmakeAdmin("dave", [erinHandle]);
    }, 900_000);

    it("TC-AUTH-050 second run: a session of dave's last verified more than the window ago gets the same refusals against erin", async () => {
      const erin = await scratchAdmin("e50b");
      const carolHandle = await w.handle("carol");
      const stale = await S.notFresh("dave");
      const m = await S.mark();
      const outs = [
        (await adm.revokeSessions(stale, erin.handle)).out,
        (await adm.turnOff(stale, erin.handle)).out,
        (await S.saveRoles(stale, erin.handle, false)).out,
        (await adm.removeSteward(stale, w.scope("S-fin"), carolHandle)).out,
      ];
      for (const out of outs) expect(outcomeOf(out), "a session past the window is sent to step up").toBe("stepup");
      expect(await S.actionsSince(m), "nothing was written").toEqual([]);
      expect(await S.canOpenAdmin(erin.user), "erin is still an administrator").toBe(true);
      await S.unmakeAdmin("dave", [erin.handle]);
    }, 600_000);

    it("TC-AUTH-050 third run: erin removes her own admin role: refused outside the window, accepted inside it, with a record and a notice to erin and dave", async () => {
      const erin = await scratchAdmin("e50c");
      const lateErin = await S.notFresh(erin.user);
      const m = await S.mark();
      expect(outcomeOf((await S.saveRoles(lateErin, erin.handle, false)).out), "from a session that is not fresh").toBe("stepup");
      expect(await S.records(m, "account.role"), "no record was written").toEqual([]);
      const freshErin = await S.fresh(erin.user);
      const before = { dave: await S.noticesOf("dave"), erin: await S.noticesOf(erin.user) };
      // Accepted: the record below shows it. The answer redirects to erin's account page, which she, no longer an admin, is refused (REQ-ADM-001), so the
      // page after the save is either the account page or the fixed page for a person who is not an admin.
      expect(["ok", "not_admin"], "from a fresh session").toContain((await S.saveRoles(freshErin, erin.handle, false)).outcome);
      const recs = await S.records(m, "account.role");
      expect(recs, "export holds account.role").toHaveLength(1);
      expect(recs[0]?.attrs["change"], "with change removed").toBe("removed");
      expect(await S.noticesOf("dave"), "dave has a notice of it").not.toBe(before.dave);
      expect(await S.noticesOf(erin.user), "erin has a notice of it").not.toBe(before.erin);
      expect(await S.canOpenAdmin(erin.user), "erin is no longer an administrator").toBe(false);
    }, 600_000);
  });

  // ============================================================================================================================================================
  describe("TC-AUTH-051 the last enabled admin", () => {
    beforeAll(sanity("TC-AUTH-051 start"), 240_000);
    afterAll(clean("TC-AUTH-051 end"), 120_000);

    it("TC-AUTH-051 (a) dave is the only admin: removing his own role and disabling his own account are refused", async () => {
      const dHandle = await daveHandle();
      const m = await S.mark();
      expect(outcomeOf((await S.saveRoles(await S.fresh("dave"), dHandle, false)).out), "his own admin role cannot be removed").not.toBe("ok");
      // The server may refuse by not offering the form at all on his own account's turn-off page; a form it offers must be refused when sent.
      const d2 = await S.fresh("dave");
      const offPage = await d2.get(ADMIN_PATH.accountAction(dHandle, "turn-off"));
      const off = offPage.hasForm({ action: accountActionPattern(dHandle, "turn-off") }) ? outcomeOf(await adm.send(d2, offPage, { action: accountActionPattern(dHandle, "turn-off") })) : "not offered";
      expect(off, "his own account cannot be turned off").not.toBe("ok");
      expect(await S.actionsSince(m), "no record").toEqual([]);
      expect(await S.canOpenAdmin("dave"), "he is still an enabled administrator").toBe(true);
    }, 300_000);

    it("TC-AUTH-051 (b) dave and erin each remove (then disable) the other at the same moment, 20 rounds each: one of them is always left", async () => {
      const erin = await D.totpAccount("e51b");
      const dHandle = await daveHandle();
      await S.makeAdmin(await S.fresh("dave"), erin.user);
      const removal = (b: Browser, h: string): Promise<Outcome> => S.saveRoles(b, h, false).then((r) => r.outcome);
      const disabling = (b: Browser, h: string): Promise<Outcome> => adm.turnOff(b, h).then((r) => outcomeOf(r.out));
      for (const [label, act] of [["removal of the admin role", removal], ["disabling", disabling]] as const) {
        for (let round = 1; round <= 20; round++) {
          const [bd, be] = [await S.fresh("dave"), await S.fresh(erin.user)];
          const m = await S.mark();
          const results = await Promise.all([act(bd, erin.handle), act(be, dHandle)]);
          const applied = results.filter((o) => o === "ok").length;
          const left = [await S.canOpenAdmin("dave"), await S.canOpenAdmin(erin.user)];
          expect(left.some(Boolean), `${label}, round ${String(round)}: at least one of them is an enabled admin who can open the admin page (${results.join(",")})`).toBe(true);
          const written = (await S.since(m)).filter((r) => /^account\.(role|disable)$/.test(r.action)).length;
          expect(written, `${label}, round ${String(round)}: one record for each change that took effect and none for a refused one`).toBe(applied);
          // Both administrators again, enabled, before the next round: the survivor makes the other whole.
          const sb = await S.fresh(left[0] === true ? "dave" : erin.user);
          for (const h of [dHandle, erin.handle]) {
            // Turn-on is offered only for an account that is off.
            const onPage = await sb.get(ADMIN_PATH.accountAction(h, "turn-on"));
            if (onPage.hasForm({ action: accountActionPattern(h, "turn-on") })) await adm.send(sb, onPage, { action: accountActionPattern(h, "turn-on") });
            await S.saveRoles(sb, h, true);
          }
        }
      }
      await S.unmakeAdmin("dave", [erin.handle]);
    }, 3_600_000);

    it("TC-AUTH-051 (c) an admin whose record fails to open is listed as unreadable with her role, is not counted, and can be demoted or turned off", async () => {
      const erin = await scratchAdmin("e51c");
      const dHandle = await daveHandle();
      const copy = await D.copyRow(erin.handle);
      try {
        await D.flipByte(erin.handle);
        const d = await S.fresh("dave");
        const html = (await d.get(ADMIN_PATH.accounts)).html;
        const at = html.indexOf(erin.handle.slice(0, 8));
        expect(at, "the account list shows erin's handle").toBeGreaterThanOrEqual(0);
        expect(html.slice(Math.max(0, at - 400), at + 400), "with the words of an unreadable account").toMatch(UNREADABLE_WORDS);
        expect(outcomeOf((await S.saveRoles(d, dHandle, false)).out), "dave cannot remove his own role: erin does not count").not.toBe("ok");
        const m = await S.mark();
        expect(outcomeOf((await S.saveRoles(await S.fresh("dave"), erin.handle, false)).out), "dave can remove erin's admin role").toBe("ok");
        expect(await S.records(m, "account.role"), "with a record").toHaveLength(1);
      } finally {
        await D.putBack(erin.handle, copy);
        await D.dropCopy(copy);
      }
      // A further run: two tabs on the unreadable account's screen.
      const e2 = await scratchAdmin("e51c2");
      const copy2 = await D.copyRow(e2.handle);
      try {
        await D.flipByte(e2.handle);
        // Each action has its own page: the second tab holds the turn-off form, loaded before the first tab removes the admin role on the roles page.
        const tab1 = await S.fresh("dave");
        const tab2 = tab1.fork();
        expect((await tab1.get(ADMIN_PATH.account(e2.handle))).text, "the first tab shows the unreadable account").toMatch(UNREADABLE_WORDS);
        const screen2 = await tab2.get(ADMIN_PATH.accountAction(e2.handle, "turn-off"));
        const m = await S.mark();
        expect((await S.saveRoles(tab1, e2.handle, false)).outcome, "the first tab removes her admin role").toBe("ok");
        const disabled = await tab2.submit(screen2, { action: accountActionPattern(e2.handle, "turn-off") });
        expect(["stale", "refused", "forbidden"], `disable from the older tab is refused (${outcomeOf(disabled)})`).toContain(outcomeOf(disabled));
        expect((await S.records(m, "account.disable")).length, "nothing was disabled from the older tab").toBe(0);
        expect(outcomeOf((await adm.turnOff(await S.fresh("dave"), e2.handle)).out), "disable from a freshly loaded screen is applied").toBe("ok");
      } finally {
        await D.putBack(e2.handle, copy2);
        await D.dropCopy(copy2);
        await adm.turnOn(await S.fresh("dave"), e2.handle).catch(() => undefined);
        await S.unmakeAdmin("dave", [e2.handle]);
      }
    }, 900_000);

    notBuilt("TC-AUTH-051 (e)", "personal-data erasure is not built (REQ-CRYPT-053, slice 5); the run applies to a server that offers it");
    it("TC-AUTH-051 (d) with the key service not serving, removing an admin role and disabling an account are refused and change nothing", async () => {
      const erin = await scratchAdmin("e51d");
      const bobHandle = await w.handle("bob");
      const d = await S.fresh("dave");
      // The forms are loaded while the key service serves. The provider then becomes unreachable, and the key service stops serving once the cached key is
      // past its bound (REQ-CRYPT-034, as in TC-CRYPT-008): only then are the two forms sent. dave's window has ended by then too; the key check comes
      // first (an action that cannot open a record is refused as unavailable), so the answer names the key service and not the window.
      const rolesPage = await d.get(ADMIN_PATH.accountAction(erin.handle, "roles"));
      const offPage = await d.get(ADMIN_PATH.accountAction(bobHandle, "turn-off"));
      const m = await S.mark();
      await a.fault({ target: "key_provider", mode: "error" });
      let outs: Outcome[];
      try {
        await D.jump(16 * 60_000);
        const p1 = await adm.send(d, rolesPage, { action: accountActionPattern(erin.handle, "roles") }, { [ADMIN_FORM.admin]: null });
        const p2 = await adm.send(d, offPage, { action: accountActionPattern(bobHandle, "turn-off") });
        outs = [outcomeOf(p1), outcomeOf(p2)];
      } finally {
        await a.clearFaults();
      }
      await D.jump(16 * 60_000); // the next refresh, with the provider back
      for (const o of outs) expect(o, "refused while the key service is not serving").toBe("unavailable");
      expect(await S.actionsSince(m), "no record").toEqual([]);
      expect(await S.canOpenAdmin(erin.user), "erin is still an administrator").toBe(true);
      expect(await signsInWith("bob", "bob-conformance-pw"), "bob is still enabled").toBe(true);
      await S.unmakeAdmin("dave", [erin.handle]);
    }, 600_000);
  });

  // ============================================================================================================================================================
  describe("TC-AUTH-052 account creation and the setup code", () => {
    beforeAll(sanity("TC-AUTH-052 start"), 240_000);
    afterAll(clean("TC-AUTH-052 end"), 120_000);

    notBuilt("TC-AUTH-052 (i)", "personal-data erasure of a built-in account is not built (slice 5), so no erasure can be held in progress; the spec has the harness report this run as not applicable, never as passed");
    notBuilt("TC-AUTH-052 (j) second run", "the deployment's local operator command re-enabling password sign-in for an account awaiting setup needs the REQ-SEC-079 command (BP-30) and the reenable command's handle option");

    it("TC-AUTH-052 (a) equal answers: unknown name, wrong code, expired code, another account, and a code used after setup all get one response", async () => {
      const p = await created("p52a");
      const P = ADMIN_FIXTURE.password20;
      const unknown = `${ADMIN_FIXTURE.unknownName}${uniq("")}`;
      const baseline = await setup(unknown, p.code, P);
      const same = (x: Pg, name: string, label: string): void => D.expectSameResponse(baseline, x, label, [unknown, name]);
      same(await setup(p.name, randomCode(), P), p.name, "a wrong code");
      same(await setup("erin", randomCode(), P), "erin", "erin with any code");
      const m = await S.mark();
      // the code after its expiry (the sealed expiry, 72 hours by default)
      await D.jump(73 * 3600 * 1000);
      same(await setup(p.name, p.code, P), p.name, "the code after its expiry");
      await a.resetTime();
      w.forget();
      expect(await signsInWith(p.name, P), "nothing was set by any of them").toBe(false);
      expect(await S.records(m, "account.password_change"), "no password change was written").toEqual([]);
      // a fresh run after (c): the code again after a completed setup
      const q = await created("p52a2");
      expect((await setup(q.name, q.code, ADMIN_FIXTURE.password15)).status, "setup completes").toBeLessThan(400);
      same(await setup(q.name, q.code, P), q.name, "the code after the setup completed");
    }, 900_000);

    it("TC-AUTH-052 (b) no code for an account that has a password: refused, no record, the passwords still sign in", async () => {
      const q = await created("p52b");
      await setup(q.name, q.code, ADMIN_FIXTURE.password15);
      const erin = await D.plainAccount("e52b");
      const m = await S.mark();
      for (const [who, handle] of [["erin", erin.handle], [q.name, q.handle]] as const) {
        const r = await adm.newSetupCode(await S.fresh("dave"), handle);
        expect(r.code, `no setup code is shown for ${who}`).toBeUndefined();
      }
      expect(await S.records(m, "account.setup_code"), "no record").toEqual([]);
      expect(await signsInWith(erin.user, erin.password), "erin's password still signs her in").toBe(true);
      expect(await signsInWith(q.name, ADMIN_FIXTURE.password15), "the new holder's password still signs in").toBe(true);
    }, 600_000);

    it("TC-AUTH-052 (c) setup: a password of 15 code points is accepted and sets no session; 14 and a listed one are refused with the code still working", async () => {
      const p = await created("p52c");
      const m = await S.mark();
      expect((await setup(p.name, p.code, ADMIN_FIXTURE.password14)).status, "a password of 14 code points is refused").toBeGreaterThanOrEqual(400);
      expect((await setup(p.name, p.code, process.env["WITAN_CONFORMANCE_BLOCKLIST_ENTRY_15"] ?? "password1234567")).status, "a password on the blocklist is refused").toBeGreaterThanOrEqual(400);
      const b = acc.newBrowser();
      const ok = await adm.setup(b, p.name, p.code, ADMIN_FIXTURE.password15);
      expect(ok.status, "the code still works after the refusals, and the setup is accepted").toBeLessThan(400);
      expect(setCookies(ok), "the response sets no cookie").toEqual([]);
      expect(SETUP_CODE.test(ok.text), "and shows no code").toBe(false);
      expect(await acc.signedIn(b), "no session came with it").toBe(false);
      expect(await signsInWith(p.name, ADMIN_FIXTURE.password15), "paul then signs in with the password").toBe(true);
      const change = (await S.since(m)).find((r) => r.action === "account.password_change");
      expect(change?.attrs["cause"], "account.password_change with cause setup").toBe("setup");
      expect(change?.actor, "paul's handle is the actor").toBe(p.handle);
      expect(await S.noticesOf("dave"), "dave has the notice of the setup").toMatch(/set up|setup/i);
    }, 600_000);

    it("TC-AUTH-052 (c) records: account.create with role member and dave as actor, and account.setup_code issued, and the code appears in no record", async () => {
      const m = await S.mark();
      const p = await created("p52c2");
      const recs = await S.since(m);
      expect(recs.find((r) => r.action === "account.create")?.attrs["role"], "role member").toBe("member");
      expect(recs.find((r) => r.action === "account.create")?.actor, "dave as actor").toBe(await daveHandle());
      expect(recs.find((r) => r.action === "account.setup_code")?.attrs["change"], "setup_code issued").toBe("issued");
      const dump = JSON.stringify(recs);
      expect(dump.includes(p.code) || dump.includes(p.code.replace(/-/g, "")), "the code is in no record").toBe(false);
    }, 300_000);

    it("TC-AUTH-052 (d) no role before setup: the admin role and a steward role for an account that has not set up are refused", async () => {
      const p = await created("p52d");
      const m = await S.mark();
      expect(outcomeOf((await S.saveRoles(await S.fresh("dave"), p.handle, true)).out), "the admin role").not.toBe("ok");
      expect(outcomeOf((await adm.addSteward(await S.fresh("dave"), w.scope("S-fin"), p.handle)).out), "a steward role").not.toBe("ok");
      expect(await S.actionsSince(m), "nothing changed").toEqual([]);
    }, 300_000);

    it("TC-AUTH-052 (e) failures on the setup page only void the code; failed sign-ins do not", async () => {
      const lim = await S.limits();
      const voidAt = lim.setupVoidFailures ?? 10;
      const p = await created("p52e");
      for (let i = 0; i < 10; i++) {
        await acc.signIn(p.name, { password: `wrong-${uniq("w")}`, factor: "none" });
        if (i < 9) await waitOut();
      }
      // The ten wrong sign-ins impose no wait on the setup page (REQ-PRIN-029 item 4.3): at once, C with a short password is checked, not refused unchecked.
      expect((await setup(p.name, p.code, ADMIN_FIXTURE.password14)).text, "checked at once after the sign-ins: refused for the password's length").toMatch(/Choose a password with at least 15/i);
      for (let i = 0; i < voidAt - 1; i++) {
        await setup(p.name, randomCode(), ADMIN_FIXTURE.password20);
        await waitOut();
      }
      const short = await setup(p.name, p.code, ADMIN_FIXTURE.password14);
      expect(short.text, "refused for the password's length: the code was not voided by the sign-ins").toMatch(/Choose a password with at least 15/i);
      const m = await S.mark();
      await setup(p.name, randomCode(), ADMIN_FIXTURE.password20);
      await waitOut();
      const unknown = `${ADMIN_FIXTURE.unknownName}${uniq("")}`;
      const baseline = await setup(unknown, p.code, ADMIN_FIXTURE.password20);
      D.expectSameResponse(baseline, await setup(p.name, p.code, ADMIN_FIXTURE.password20), "C gets the response of a wrong code", [unknown, p.name]);
      const voided = (await S.records(m, "account.setup_code")).find((r) => r.attrs["change"] === "voided");
      expect(voided?.actorKind, "export holds account.setup_code voided by the system").toBe("system");
      const c2 = await adm.newSetupCode(await S.fresh("dave"), p.handle);
      expect(c2.code, "a new code C2 is shown").toBeDefined();
      await waitOut();
      expect((await setup(p.name, c2.code as string, ADMIN_FIXTURE.password20)).status, "C2 works").toBeLessThan(400);
      const first = await acc.signIn(p.name, { password: ADMIN_FIXTURE.password20, factor: "none" });
      expect(await acc.signedIn(first.browser), "paul's first sign-in after setup meets no wait").toBe(true);
    }, 1_800_000);

    it("TC-AUTH-052 (f) page and declaration: the pages carry the fixed headers, the code is in no URL and a GET with it changes nothing", async () => {
      const p = await created("p52f");
      const must = (page: Pg, label: string): void => {
        expect(page.header("cache-control"), `${label}: no-store`).toMatch(/no-store/);
        expect(page.header("referrer-policy"), `${label}: no-referrer`).toBe("no-referrer");
        expect(page.header("content-security-policy") ?? "", `${label}: frame-ancestors none`).toMatch(/frame-ancestors 'none'/);
        expect(page.header("x-frame-options"), `${label}: X-Frame-Options DENY`).toBe("DENY");
      };
      must(p.out, "the page that shows the code");
      const b = acc.newBrowser();
      must(await b.get(ADMIN_PATH.setupAccount), "the setup page");
      must(await adm.setup(b, p.name, p.code, ADMIN_FIXTURE.password15), "the setup response");
      expect(b.requested.some((u) => u.includes(p.code) || u.includes(p.code.replace(/-/g, ""))), "the code appears in no URL the pages requested").toBe(false);
      const q = await created("p52f2");
      await acc.newBrowser().get(`${ADMIN_PATH.setupAccount}?code=${q.code}&name=${q.name}`);
      expect((await setup(q.name, q.code, ADMIN_FIXTURE.password15)).status, "a GET of the setup page with the code in the query changed nothing").toBeLessThan(400);
    }, 600_000);

    it("TC-AUTH-052 (g) freshness: creating an account and a new code need the window; cancelling a code does not", async () => {
      const stale = await S.notFresh("dave");
      const m = await S.mark();
      expect(outcomeOf((await adm.createAccount(stale, uniq("p52g"))).out), "creating an account from a session past the window").toBe("stepup");
      expect(await S.records(m, "account.create"), "no account was made").toEqual([]);
      const p = await created("p52g2");
      const stale2 = await S.notFresh("dave");
      expect(outcomeOf((await adm.newSetupCode(stale2, p.handle)).out), "a new code from a session past the window").toBe("stepup");
      expect(outcomeOf((await adm.cancelSetupCode(stale2, p.handle)).out), "cancelling the code is applied outside the window").toBe("ok");
      expect((await S.records(m, "account.setup_code")).some((r) => r.attrs["change"] === "cancelled"), "with change cancelled").toBe(true);
      const unknownC = `${ADMIN_FIXTURE.unknownName}${uniq("")}`;
      D.expectSameResponse(await setup(unknownC, p.code, ADMIN_FIXTURE.password20), await setup(p.name, p.code, ADMIN_FIXTURE.password20), "the cancelled code gets the response of a wrong code", [unknownC, p.name]);
    }, 600_000);

    it("TC-AUTH-052 (h) a disabled account cannot complete setup, and the refused attempts were failures", async () => {
      const lim = await S.limits();
      const p = await created("p52h");
      expect(outcomeOf((await adm.turnOff(await S.fresh("dave"), p.handle)).out), "dave disables the account").toBe("ok");
      const unknown = `${ADMIN_FIXTURE.unknownName}${uniq("")}`;
      const baseline = await setup(unknown, p.code, ADMIN_FIXTURE.password20);
      // dave is made fresh before the last request: his sign-in moves the clock to a TOTP step he has not used, which can carry it past the setup wait.
      let dave: Browser | undefined;
      for (let i = 0; i < lim.N; i++) {
        if (i > 0) await waitOut();
        if (i === lim.N - 1) dave = await S.fresh("dave");
        D.expectSameResponse(baseline, await setup(p.name, p.code, ADMIN_FIXTURE.password20), `request ${String(i + 1)} for the disabled account`, [unknown, p.name]);
      }
      if (dave === undefined) throw new Error("the server declares N below 1");
      expect(await signsInWith(p.name, ADMIN_FIXTURE.password20), "the password does not sign the account in").toBe(false);
      expect(outcomeOf((await adm.turnOn(dave, p.handle)).out), "dave enables the account during the wait").toBe("ok");
      D.expectSameResponse(baseline, await setup(p.name, p.code, ADMIN_FIXTURE.password20), "at once, the same response: a wait is in force", [unknown, p.name]);
      await waitOut();
      if (lim.N >= (lim.setupVoidFailures ?? 10)) return; // the code was voided by those failures: the spec's last sentence, covered by the void record of (e)
      expect((await setup(p.name, p.code, ADMIN_FIXTURE.password20)).status, "after the wait, C is accepted as in (c): it was not used while disabled").toBeLessThan(400);
    }, 1_800_000);

    it("TC-AUTH-052 (j) disabled password sign-in does not block setup, and setup ends it", async () => {
      const lim = await S.limits();
      const p = await created("p52j");
      for (let i = 0; i < lim.L; i++) {
        await acc.signIn(p.name, { password: `wrong-${uniq("w")}`, factor: "none" });
        await waitOut();
      }
      const m = await S.mark();
      expect((await setup(p.name, p.code, ADMIN_FIXTURE.password20)).status, "paul sends C after the waits: accepted as in (c)").toBeLessThan(400);
      expect(await signsInWith(p.name, ADMIN_FIXTURE.password20), "paul then signs in").toBe(true);
      expect(await S.actionsSince(m), "export holds no account.password_reenable for paul").not.toContain("account.password_reenable");
    }, 1_800_000);

    it("TC-AUTH-052 (k) refused requests count toward nothing: 20 requests during a wait do not void the code", async () => {
      const lim = await S.limits();
      if (lim.N >= (lim.setupVoidFailures ?? 10)) return; // applies only where N is less than the number that voids a code (the spec's own applicability sentence)
      const p = await created("p52k");
      for (let i = 0; i < lim.N; i++) {
        await setup(p.name, randomCode(), ADMIN_FIXTURE.password20);
        if (i < lim.N - 1) await waitOut();
      }
      const m = await S.mark();
      const unknown = `${ADMIN_FIXTURE.unknownName}${uniq("")}`;
      const baseline = await setup(unknown, randomCode(), ADMIN_FIXTURE.password20);
      for (let i = 0; i < 20; i++) D.expectSameResponse(baseline, await setup(p.name, randomCode(), ADMIN_FIXTURE.password20), `refused request ${String(i + 1)}`, [unknown, p.name]);
      await waitOut();
      expect((await setup(p.name, p.code, ADMIN_FIXTURE.password20)).status, "C is accepted after the wait").toBeLessThan(400);
      expect((await S.records(m, "account.setup_code")).some((r) => r.attrs["change"] === "voided"), "no voided record").toBe(false);
    }, 1_800_000);
  });

  // ============================================================================================================================================================
  describe("TC-AUTH-060 the setup page does not delay password sign-in", () => {
    beforeAll(sanity("TC-AUTH-060 start"), 240_000);
    afterAll(clean("TC-AUTH-060 end"), 120_000);
    // These runs test the waits themselves: the driver must not wait them out before a sign-in.
    beforeEach(() => {
      acc.waitsOut = false;
    });
    afterEach(() => {
      acc.waitsOut = true;
    });

    const P = ADMIN_FIXTURE.password20;
    /** Three client addresses of the run's own (TC-AUTH-030's S1, S2, S3), named in `X-Forwarded-For` through the trusted proxy. */
    const sources = (): { S1: string; S2: string; S3: string } => ({ S1: nextSource(), S2: nextSource(), S3: nextSource() });
    const setupFrom = (src: string, name: string, code: string, password = P): Promise<Pg> => adm.setup(acc.browserFrom(src), name, code, password);
    const signInFrom = async (src: string, name: string, password: string): Promise<boolean> =>
      acc.signedIn((await acc.signIn(name, { browser: acc.browserFrom(src), password, factor: "none" })).browser);
    /** dave creates the account and its holder completes setup with P (paul of the spec). */
    const completedAccount = async (prefix: string): Promise<{ name: string; handle: string }> => {
      const p = await created(prefix);
      expect((await setup(p.name, p.code, P)).status, `${p.name} completes setup`).toBeLessThan(400);
      return p;
    };
    /** (e) In the state the run is in: `paul` with any code, `rita` with a wrong code and `quentin` with any code get the same status and body. */
    const equalAnswers = async (label: string, paul: string, rita: string): Promise<void> => {
      const quentin = `${ADMIN_FIXTURE.unknownName}${uniq("")}`;
      const base = await setup(quentin, randomCode(), P);
      D.expectSameResponse(base, await setup(paul, randomCode(), P), `${label} (e): paul with any code`, [quentin, paul]);
      D.expectSameResponse(base, await setup(rita, randomCode(), P), `${label} (e): rita with a wrong code`, [quentin, rita]);
    };
    /** Wrong codes for the account until a setup wait is in force (N wrong codes, each wait but the last waited out). */
    const intoSetupWait = async (name: string, n: number): Promise<void> => {
      for (let i = 0; i < n; i++) {
        await setup(name, randomCode(), P);
        if (i < n - 1) await waitOut();
      }
    };

    it("TC-AUTH-060 (a) a completed account across pages: each failed setup request is followed at once by a sign-in from another source that succeeds", async () => {
      const lim = await S.limits();
      const paul = await completedAccount("p60a");
      const s = sources();
      // N setup requests from S1 (a few more where N is small, still under the source limit M), each followed at once by paul's sign-in from S2.
      const rounds = Math.max(1, Math.min(lim.N + 2, lim.M - 1));
      for (let i = 0; i < rounds; i++) {
        if (i > 0) await waitOut();
        await setupFrom(s.S1, paul.name, randomCode());
        expect(await signInFrom(s.S2, paul.name, P), `sign-in from S2 at once after setup failure ${String(i + 1)}`).toBe(true);
      }
      await equalAnswers("after (a)", paul.name, (await created("r60a")).name);
    }, 900_000);

    it("TC-AUTH-060 (b) no cap through the setup page: L plus one setup failures disable nothing, and the next wrong password meets the first wait", async () => {
      const lim = await S.limits();
      const paul = await completedAccount("p60b");
      const m = await S.mark();
      for (let i = 0; i <= lim.L; i++) {
        await setup(paul.name, randomCode(), P);
        await waitOut();
      }
      expect(await S.records(m, "account.password_disable"), "export holds no account.password_disable").toEqual([]);
      const s = sources();
      expect(await signInFrom(s.S2, paul.name, `wrong-${uniq("w")}`), "one wrong password").toBe(false);
      // The server's first wait, not a longer one: once it has passed, P signs paul in.
      await D.jump((lim.firstWaitSeconds + 1) * 1000);
      expect(await signInFrom(s.S2, paul.name, P), "after the first wait, P signs paul in").toBe(true);
      await equalAnswers("after (b)", paul.name, (await created("r60b")).name);
    }, 1_800_000);

    it("TC-AUTH-060 (c) the setup page is still throttled: during a setup wait C gets the one response and is not used; after it, C is accepted", async () => {
      const lim = await S.limits();
      const rita = await created("r60c");
      await intoSetupWait(rita.name, lim.N);
      const unknown = `${ADMIN_FIXTURE.unknownName}${uniq("")}`;
      D.expectSameResponse(await setup(unknown, rita.code, P), await setup(rita.name, rita.code, P), "C during the setup wait gets the one response", [unknown, rita.name]);
      await equalAnswers("during the wait of (c)", (await completedAccount("p60c")).name, rita.name);
      await waitOut();
      expect((await setup(rita.name, rita.code, P)).status, "after the wait, C is accepted: it was not used").toBeLessThan(400);
    }, 900_000);

    it("TC-AUTH-060 (d) the other direction: a wait of password sign-in does not hold back the setup page", async () => {
      const lim = await S.limits();
      const rita = await created("r60d");
      const s = sources();
      for (let i = 0; i < lim.N; i++) {
        if (i > 0) await waitOut();
        expect(await signInFrom(s.S2, rita.name, `wrong-${uniq("w")}`), `wrong password ${String(i + 1)}`).toBe(false);
      }
      expect((await setupFrom(s.S1, rita.name, rita.code)).status, "at once, C is accepted on the setup page").toBeLessThan(400);
      await equalAnswers("after (d)", (await completedAccount("p60d")).name, rita.name);
    }, 900_000);

    it("TC-AUTH-060 (f) the source limit is shared: M setup failures from S1 refuse paul's sign-in from S1; from S3 it succeeds", async () => {
      const lim = await S.limits();
      const paul = await completedAccount("p60f");
      const s = sources();
      for (let i = 0; i < lim.M; i++) await setupFrom(s.S1, `${ADMIN_FIXTURE.unknownName}${uniq("")}`, randomCode());
      const fromS1 = await acc.signIn(paul.name, { browser: acc.browserFrom(s.S1), password: P, factor: "none" });
      expect(await acc.signedIn(fromS1.browser), "from S1 refused").toBe(false);
      expect(await signInFrom(s.S3, paul.name, P), "from S3 it succeeds").toBe(true);
      // Last: this wrong password puts paul's account in its first wait, which this describe does not wait out.
      const wrongFromS4 = await acc.signIn(paul.name, { browser: acc.browserFrom(nextSource()), password: `wrong-${uniq("w")}`, factor: "none" });
      D.expectSameResponse(wrongFromS4.page, fromS1.page, "the one response of REQ-SEC-062 item 5", [paul.name, paul.name]);
    }, 900_000);

    it("TC-AUTH-060 (g) a new code ends the setup wait, also after a cancel; it does not reset the source counter", async () => {
      const lim = await S.limits();
      // dave is made fresh before each wait starts: a step-up may move the clock to a new TOTP step, which would end the wait it is meant to cut short.
      const inWait = async (name: string, code: string): Promise<void> => {
        const unknown = `${ADMIN_FIXTURE.unknownName}${uniq("")}`;
        D.expectSameResponse(await setup(unknown, code, P), await setup(name, code, P), "the right code is refused: a setup wait is in force", [unknown, name]);
      };
      // A replaced code during the wait.
      const rita = await created("r60g");
      const d1 = await S.fresh("dave");
      await intoSetupWait(rita.name, lim.N);
      await inWait(rita.name, rita.code);
      const m = await S.mark();
      const c2 = await adm.newSetupCode(d1, rita.handle);
      expect(c2.code, "dave is shown C2").toBeDefined();
      expect((await setup(rita.name, c2.code as string, P)).status, "at once, C2 is accepted").toBeLessThan(400);
      expect((await S.records(m, "account.setup_code")).some((r) => r.attrs["change"] === "replaced"), "account.setup_code replaced").toBe(true);
      // A cancelled code, then a new one, during the wait.
      const rita2 = await created("r60g2");
      const d2 = await S.fresh("dave");
      await intoSetupWait(rita2.name, lim.N);
      await inWait(rita2.name, rita2.code);
      expect(outcomeOf((await adm.cancelSetupCode(d2, rita2.handle)).out), "dave cancels C").toBe("ok");
      const c3 = await adm.newSetupCode(d2, rita2.handle);
      expect(c3.code, "dave is shown C2").toBeDefined();
      expect((await setup(rita2.name, c3.code as string, P)).status, "at once, C2 is accepted after the cancel").toBeLessThan(400);
      // The source counter is not reset by a new code.
      const rita3 = await created("r60g3");
      const s = sources();
      for (let i = 0; i < lim.M; i++) await setupFrom(s.S1, `${ADMIN_FIXTURE.unknownName}${uniq("")}`, randomCode());
      const c4 = await adm.newSetupCode(await S.fresh("dave"), rita3.handle);
      expect(c4.code, "dave is shown C2").toBeDefined();
      const unknown = `${ADMIN_FIXTURE.unknownName}${uniq("")}`;
      D.expectSameResponse(await setup(unknown, randomCode(), P), await setupFrom(s.S1, rita3.name, c4.code as string), "from S1, C2 gets the one response", [unknown, rita3.name]);
      expect((await setupFrom(s.S3, rita3.name, c4.code as string)).status, "from S3, C2 is accepted: it was not used").toBeLessThan(400);
    }, 1_800_000);
  });

  // ============================================================================================================================================================
  describe("TC-AUTH-053 access to the admin page is live", () => {
    beforeAll(sanity("TC-AUTH-053 start"), 240_000);
    afterAll(clean("TC-AUTH-053 end"), 120_000);

    it("TC-AUTH-053 (a) bob, signed in and fresh, gets one response for every admin URL, real or random, and for a POST", async () => {
      const bob = (await acc.signIn("bob", { factor: "none" })).browser;
      const claudeRef = await entryOf(await S.fresh("dave"), "claude");
      const random = (): string => randomBytes(10).toString("hex");
      const urls = [
        ADMIN_PATH.overview,
        ADMIN_PATH.account(await w.handle("carol")),
        ADMIN_PATH.account(random()),
        ADMIN_PATH.scope(w.scope("S-fin")),
        ADMIN_PATH.scope(random()),
        ADMIN_PATH.agent(claudeRef),
        ADMIN_PATH.agent(random()),
      ];
      const m = await S.mark();
      const shapes = new Set<string>();
      for (const u of urls) shapes.add(shape(await bob.get(u)));
      expect(shapes.size, "every GET gets the same response apart from request IDs and dates").toBe(1);
      expect(outcomeOf(await bob.get(ADMIN_PATH.overview)), "the fixed page for a person who is not an admin").toBe("not_admin");
      const post = await bob.postForm(ADMIN_PATH.agentAction(claudeRef, "access"), [["csrf", "x"]]);
      const postRandom = await bob.postForm(ADMIN_PATH.agentAction(random(), "access"), [["csrf", "x"]]);
      expect(shape(post), "a post for a real entry and one for a random reference get the same response").toBe(shape(postRandom));
      expect(await S.actionsSince(m), "nothing changes").toEqual([]);
    }, 300_000);

    it("TC-AUTH-053 (b) a demotion between the form and the post: nothing changes and no record is written", async () => {
      const erin = await scratchAdmin("e53b");
      const dave = await S.fresh("dave");
      const claudeRef = await entryOf(dave, "claude");
      // dave loads the grant form for claude as an admin; erin removes dave's role; dave, still fresh, posts the form.
      const form = await dave.get(ADMIN_PATH.agentAction(claudeRef, "access"));
      expect((await S.saveRoles(await S.fresh(erin.user), await daveHandle(), false)).outcome, "erin removes dave's role").toBe("ok");
      const m = await S.mark();
      expect(outcomeOf(await dave.submit(form, { action: /access/ })), "dave's post is answered as a person who is not an admin").not.toBe("ok");
      expect(await S.actionsSince(m), "no record is written").toEqual([]);
      expect((await S.saveRoles(await S.fresh(erin.user), await daveHandle(), true)).outcome, "erin makes dave an administrator again").toBe("ok");
      await S.unmakeAdmin("dave", [erin.handle]);
    }, 600_000);

    it("TC-AUTH-053 (c) a binding session and a recovery session of an admin are refused the overview", async () => {
      const t = await scratchAdmin("e53c");
      const rec = await acc.signIn(t.user, { factor: "recovery" });
      expect(await acc.recoveryLive(rec.browser), "a recovery session starts").toBe(true);
      expect(outcomeOf(await rec.browser.get(ADMIN_PATH.overview)), "the recovery session is refused").not.toBe("ok");
      // The binding session: after a reset the next password sign-in of an account with a short password opens only a binding session (REQ-SEC-063).
      const short = "ten-chars1";
      await a.setPassword(t.user, short);
      expect(outcomeOf((await adm.reset(await S.fresh("dave"), t.handle)).out), "dave resets the factors").toBe("ok");
      const binding = (await acc.signIn(t.user, { password: short, factor: "none" })).browser;
      expect(outcomeOf(await binding.get(ADMIN_PATH.overview)), "the binding session is refused").not.toBe("ok");
      await S.unmakeAdmin("dave", [t.handle]);
    }, 600_000);
  });

  // ============================================================================================================================================================
  describe("TC-AUTH-054 admin forms are bound to the state shown, used once, and write the approval defaults", () => {
    beforeAll(sanity("TC-AUTH-054 start"), 240_000);
    afterAll(clean("TC-AUTH-054 end"), 120_000);

    it("TC-AUTH-054 (a) the client's redirect origin changes between load and approve: the approve is refused, the entry stays new, no grant is written", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      const form = await d.get(ADMIN_PATH.agentAction(ref, "approve"));
      const m = await S.mark();
      try {
        const other = await documentGainsOtherOrigin("newbie");
        const out = await d.submit(form, { action: /approve/ }, { access: "choose", ...cellOverrides(form.form({ action: /approve/ }), { "groups:read": "allow" }) });
        expect(outcomeOf(out), "the form is refused as changed").toBe("stale");
        expect(out.text, "the page shows the entry's current state with both sets of hosts").toContain(other);
        const byDave = (await S.since(m)).filter((r) => r.actorKind === "person" && /^agent\.(status|grant)$/.test(r.action));
        expect(byDave, "export holds no agent.status or agent.grant record by dave").toEqual([]);
      } finally {
        w.serveClientDocument("newbie", { redirectUris: [w.client("newbie").redirectUri] });
      }
    }, 600_000);

    it("TC-AUTH-054 (b) two reset forms of carol: the second is refused after a new factor, and one factor.reset is written with the reason", async () => {
      const t = await D.totpAccount("e54b");
      const d = await S.fresh("dave");
      const first = await d.get(ADMIN_PATH.accountAction(t.handle, "reset"));
      const second = await d.get(ADMIN_PATH.accountAction(t.handle, "reset"));
      const m = await S.mark();
      expect(outcomeOf(await d.submit(first, { action: /reset/ }, { reason: "factors_lost", [ADMIN_FORM.resetTick]: "1" })), "the first reset is applied").toBe("ok");
      // The holder binds a new factor (her password alone opens a binding session).
      await acc.enrolTotp((await acc.pageSession(t.user)).browser, t.user);
      const out2 = await d.submit(second, { action: /reset/ }, { reason: "factors_lost", [ADMIN_FORM.resetTick]: "1" });
      expect(["stale", "forbidden"], `the second form is refused (${outcomeOf(out2)})`).toContain(outcomeOf(out2));
      expect(await acc.signedIn((await acc.signIn(t.user, { factor: "totp" })).browser), "the new factor still verifies").toBe(true);
      const resets = await S.records(m, "factor.reset");
      expect(resets, "export holds one factor.reset").toHaveLength(1);
      expect(resets[0]?.attrs["reason"], "with the reason dave chose").toBe("factors_lost");
    }, 900_000);

    it("TC-AUTH-054 (c) each form submitted twice by dave changes nothing the second time: approve an agent, add a member, create a scope", async () => {
      const d = await S.fresh("dave");
      const g = await adm.createGroup(d, `G54c${sfx}${uniq("")}`);
      expect(g.id, "the group was made on the admin page").toBeDefined();
      const member = await D.plainAccount("e54c");
      // The members form is the result of a search on the group's page (the page map); the same form is sent twice.
      const memberForm = await d.submit(await d.get(ADMIN_PATH.group(g.id as string)), { action: /\/search(?:[?#]|$)/ }, { term: member.user });
      const m = await S.mark();
      const tick = { [`p__${member.handle}`]: "1" };
      expect(outcomeOf(await d.submit(memberForm, { action: /\/members(?:[?#]|$)/ }, tick)), "the first submission adds the member").toBe("ok");
      await d.submit(memberForm, { action: /\/members(?:[?#]|$)/ }, tick);
      expect((await S.records(m, "group.member_add")).length, "the second submission writes no record").toBe(1);
      const scopeForm = await d.get(ADMIN_PATH.scopeNew);
      const name = `S54c${uniq("")}`;
      await d.submit(scopeForm, { action: /^\/admin\/scopes\/new(?:[?#]|$)/, field: "name" }, { name });
      expect(outcomeOf(await d.submit(scopeForm, { action: /^\/admin\/scopes\/new(?:[?#]|$)/, field: "name" }, { name })), "the second creation is answered as used").toBe("stale");
      expect((await S.records(m, "scope.create")).length, "one scope.create").toBe(1);
      const approve = await d.get(ADMIN_PATH.agentAction(await entryOf(d, "newbie"), "approve"));
      await d.submit(approve, { action: /approve/ });
      // The spec asks only that the second submission change nothing and write no record: the reference server answers it as an action no longer offered
      // (the entry is not `new` any more), which it decides before the token.
      expect(outcomeOf(await d.submit(approve, { action: /approve/ })), "the second approval is refused").not.toBe("ok");
      expect((await S.records(m, "agent.status")).filter((r) => r.attrs["change"] === "approve").length, "one approval").toBe(1);
      await resetEntry("newbie"); // (d) approves newbie as a new entry
    }, 900_000);

    it("TC-AUTH-054 (d) defaults: approving newbie with no other grant writes the default grants under one action id; a removed default takes effect", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      const m = await S.mark();
      expect(outcomeOf((await adm.setAccess(d, ref, {}, { approve: true })).out), "dave approves newbie with no other grant").toBe("ok");
      const recs = await S.since(m);
      const status = recs.find((r) => r.action === "agent.status");
      expect(status?.attrs["change"], "agent.status change approve").toBe("approve");
      expect(status?.attrs["status"], "status approved").toBe("approved");
      const actions = recs.filter((r) => r.action === "agent.grant").map((r) => r.attrs["actions"] ?? "");
      for (const want of ["delete", "read", "write_private"]) expect(actions.join("+"), `allow ${want} on private is among the defaults`).toContain(want);
      expect(new Set(recs.map((r) => r.attrs["action_id"])).size, "all under one action_id").toBe(1);
      w.forget();
      expect((await getItem(w, "alice", "newbie", w.id("PA"))).isError, "control: alice's private note is readable through newbie while read is stored").toBe(false);
      // dave removes the allow grant of read on private (not fresh): in ctx(alice, newbie) brain_get of PA gives NX-EQ(PA).
      expect(outcomeOf((await adm.setAccess(await S.notFresh("dave"), ref, { "private:read": "unset" })).out), "narrowing needs no fresh window").toBe("ok");
      w.forget();
      expectNxEq(await getItem(w, "alice", "newbie", w.id("PA")), await getItem(w, "alice", "newbie", randomId()), "brain_get of PA in ctx(alice, newbie) once read is removed");
      await resetEntry("newbie");
    }, 900_000);

    it("TC-AUTH-054 (e) preset: a crafted POST through the preset for loopy (A3) is refused and writes nothing; the same grants one by one are accepted", async () => {
      await a.signIn("alice", w.client("loopy")).catch(() => undefined);
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "loopy");
      const m = await S.mark();
      try {
        expect(outcomeOf((await adm.setAccess(d, ref, {}, { approve: true, preset: true })).out), "the preset is refused for an A3 entry").not.toBe("ok");
        expect(await S.actionsSince(m), "nothing was written").toEqual([]);
        // An approval that would give the A3 entry an allow on org shows the warning again, and nothing is saved before dave goes on (REQ-ADM-042).
        const d2 = await S.fresh("dave");
        const m2 = await S.mark();
        const broad = await adm.setAccess(d2, ref, { "private:read": "allow", "org:read": "allow" }, { approve: true });
        expect(outcomeOf(broad.out), "an allow on org for an A3 entry: the warning before the approval").toBe("confirm");
        expect(broad.out.text, "the page lists read on org").toMatch(/read in (the )?org/i);
        expect(broad.out.text, "it does not list private").not.toMatch(/private notes/i);
        expect(broad.out.text, "it says that nothing is saved yet").toMatch(/nothing is saved yet/i);
        expect(await S.actionsSince(m2), "nothing was written before dave goes on").toEqual([]);
        expect((await d2.get(ADMIN_PATH.agentAction(ref, "approve"))).hasForm({ action: /\/approve/ }), "loopy still awaits its approval").toBe(true);
        expect(outcomeOf(await d2.submit(broad.out, { action: /\/approve/ })), "dave goes on: the approval completes").toBe("ok");
        // Second part: the page lists each allow the save adds and the deny it removes.
        const DENIED = /no longer denied: read in (the )?org/i;
        const save = async (cells: Record<string, "allow" | "deny" | "unset">) => {
          const b = await S.fresh("dave");
          return { b, out: (await adm.setAccess(b, ref, cells)).out };
        };
        expect(outcomeOf((await save({ "org:read": "deny" })).out), "second part, setup: a deny of read on org").toBe("ok");
        const m3 = await S.mark();
        const three = (await save({ "groups:read": "allow", [`${w.scope("S-fin")}:read`]: "allow", "org:read": "unset" })).out;
        expect(outcomeOf(three), "second part: the warning before the save").toBe("confirm");
        for (const line of [/read in every group scope/i, /read in S-fin/i, DENIED]) expect(three.text, "second part: the page lists all three").toMatch(line);
        expect(await S.actionsSince(m3), "second part: nothing was written").toEqual([]);
        // Third part: a save that only removes the deny.
        const only = await save({ "groups:read": "allow" });
        expect(outcomeOf(await only.b.submit(only.out, { action: /\/access/ })), "third part, setup: allow read on groups, through the warning").toBe("ok");
        const m4 = await S.mark();
        const removal = await save({ "org:read": "unset" });
        expect(outcomeOf(removal.out), "third part: the warning before a save that only removes the deny").toBe("confirm");
        expect(removal.out.text, "third part: the page lists the removed deny").toMatch(DENIED);
        expect(removal.out.text, "third part: and nothing else").not.toMatch(/every group scope|S-fin|private notes/i);
        expect(await S.actionsSince(m4), "third part: nothing was written before dave goes on").toEqual([]);
        expect(outcomeOf(await removal.b.submit(removal.out, { action: /\/access/ })), "third part: dave goes on").toBe("ok");
        expect(await S.actionsSince(m4), "third part: the deny is removed").toEqual(["agent.grant"]);
        await restoreLoopy();
        const one = await adm.setAccess(await S.fresh("dave"), ref, { "private:read": "allow" }, { approve: true });
        expect(outcomeOf(one.out), "the same grants added one by one are accepted").toBe("ok");
      } finally {
        await restoreLoopy();
      }
    }, 900_000);

    it("TC-AUTH-054 (f) a grant added to a new entry without approving it is refused", async () => {
      await a.signIn("alice", w.client("chatgpt")).catch(() => undefined);
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "chatgpt");
      const m = await S.mark();
      const r = await adm.setAccess(d, ref, { "org:read": "allow" });
      expect(outcomeOf(r.out), "a grant on a new entry").not.toBe("ok");
      if (!r.offered) {
        // The page offers no access form for a new entry: a crafted POST to the access action with the approve form's token and fields is refused too.
        const approve = await d.get(ADMIN_PATH.agentAction(ref, "approve"));
        const form = approve.form({ action: /\/approve/ });
        const crafted = await d.submitForm(approve, { ...form, action: ADMIN_PATH.agentAction(ref, "access") });
        expect(outcomeOf(crafted), "a crafted grant on the new entry").not.toBe("ok");
      }
      expect(await S.actionsSince(m), "nothing was written").toEqual([]);
    }, 300_000);

    it("TC-AUTH-054 (g) a mixed save for claude: refused outside the window, applied inside it; a save that only narrows is applied outside it", async () => {
      const claude = await entryOf(await S.fresh("dave"), "claude");
      const mixed = { "org:read": "unset", [`${w.scope("S-fin")}:reject`]: "allow" } as const;
      const stale = await S.notFresh("dave");
      const m = await S.mark();
      expect(outcomeOf((await adm.setAccess(stale, claude, mixed)).out), "from a session that is not fresh").toBe("stepup");
      expect(await S.records(m, "agent.grant"), "nothing changed").toEqual([]);
      expect(outcomeOf((await adm.setAccess(await S.fresh("dave"), claude, mixed)).out), "fresh: both applied").toBe("ok");
      expect((await S.records(m, "agent.grant")).length, "both grants are recorded").toBeGreaterThanOrEqual(2);
      expect(outcomeOf((await adm.setAccess(await S.notFresh("dave"), claude, { "groups:read": "unset", "org:propose": "deny" })).out), "a save that only removes allows and adds denies is applied outside the window").toBe("ok");
      await restoreClaude(); // (h) and the sanity check need claude as the fixture has it
    }, 900_000);

    it("TC-AUTH-054 (h) blocking and unblocking: a blocked entry takes no widening, the unblock page shows what returns, and the unblock restores the status", async () => {
      const claude = await entryOf(await S.fresh("dave"), "claude");
      // The spec's claude holds allow `read` on `org` and no allow `propose` there; the fixture's also holds `propose`, so adding it back would change
      // nothing. Take it away first (a narrowing), so the later save is a widening. The finally restores the fixture's grants.
      expect(outcomeOf((await adm.setAccess(await S.fresh("dave"), claude, { "org:propose": "unset" })).out), "setup: claude holds no allow propose on org").toBe("ok");
      w.forget();
      const held = await w.token("alice", "claude");
      expect(outcomeOf((await adm.block(await S.fresh("dave"), claude)).out), "dave blocks claude").toBe("ok");
      try {
        w.forget();
        expect((await w.callWith(held, "brain_search", { query: "x" })).http, "ctx(alice, claude) is refused").not.toBe(200);
        const cookie = await a.login("alice");
        expect((await a.codeIssued(cookie, w.client("claude"))).issued, "a sign-in during the block gives no code").toBe(false);
        const step = await a.authorize(cookie, w.client("claude"));
        const back = (await a.approve(step.cookie, step.res, "deny")).headers.get("location") ?? "";
        expect(back, "and returns access_denied to the client").toContain("error=access_denied");
        expect(outcomeOf((await adm.setAccess(await S.fresh("dave"), claude, { "org:propose": "allow" })).out), "adding allow propose on org is refused").not.toBe("ok");
        expect(outcomeOf((await adm.setAccess(await S.notFresh("dave"), claude, { "org:read": "unset" })).out), "removing allow read on org (not fresh) is applied").toBe("ok");
        const page = await (await S.fresh("dave")).get(ADMIN_PATH.agentAction(claude, "unblock"));
        expect(page.text, "the unblock page shows the status claude returns to").toMatch(/approved/i);
        expect(page.text, "and its client ID host").toContain(hostOf("claude"));
        const m = await S.mark();
        expect(outcomeOf((await adm.unblock(await S.fresh("dave"), claude)).out), "dave, fresh, unblocks claude").toBe("ok");
        const un = (await S.records(m, "agent.status"))[0];
        expect(un?.attrs["change"], "agent.status change unblock").toBe("unblock");
        expect(un?.attrs["status"], "status approved").toBe("approved");

        // The last run: the document names another redirect origin while claude is blocked, and the server fetches it (REQ-PRIN-022).
        expect(outcomeOf((await adm.block(await S.fresh("dave"), claude)).out), "dave blocks claude again").toBe("ok");
        const reset = await S.mark();
        w.serveClientDocument("claude", { redirectUris: [w.client("claude").redirectUri, `https://other${uniq("")}.example.test/cb`] });
        await D.jump(48 * 3600 * 1000);
        await a.authorize(await a.login("alice"), w.client("claude"));
        await a.resetTime();
        w.forget();
        expect(await statusOf("claude"), "claude stays blocked").toBe("blocked");
        expect((await a.sql("item", `select count(*) from agent_grants where client_id = ${quote(w.client("claude").clientId)}`)).trim(), "its grants are removed").toBe("0");
        const rs = (await S.records(reset, "agent.status")).find((r) => r.attrs["change"] === "reset");
        expect(rs?.attrs, "agent.status change reset").toMatchObject({ status: "blocked", cause: "metadata_changed" });
        expect(outcomeOf((await adm.unblock(await S.fresh("dave"), claude)).out), "dave, fresh, unblocks claude again").toBe("ok");
        expect(await statusOf("claude"), "its status is new").toBe("new");
      } finally {
        // Later suites read through claude: it must not stay blocked, and its own document and the fixture's grants come back.
        w.serveClientDocument("claude", { redirectUris: [w.client("claude").redirectUri] });
        await adm.unblock(await S.fresh("dave"), claude).catch(() => undefined);
        if ((await statusOf("claude")) === "approved") await restoreClaude();
        else await reapproveClaude();
      }
    }, 900_000);

    // ---- (i) approval records equal the stored grants (REQ-AUTHZ-044 item 2, REQ-AUD-071; decisions #316, #317). Each part is a fresh run, and dave is fresh. ----
    const quote = (v: string): string => `'${v.replace(/'/g, "''")}'`;
    /** The agent registry's own status of the entry, by storage. */
    const statusOf = async (agent: "claude" | "newbie"): Promise<string> => (await a.sql("item", `select status from agents where client_id = ${quote(w.client(agent).clientId)}`)).trim();
    /** The grants the access page of an approved entry shows: every cell not left at "not set", as `<selector>.<action>=<effect>` (the page's cell names are `c__<row>.<action>`). */
    const shownGrants = async (agent: "claude" | "newbie"): Promise<string[]> => {
      const d = await S.fresh("dave");
      const page = await d.get(ADMIN_PATH.agentAction(await entryOf(d, agent), "access"));
      return page
        .form({ action: /\/access/ })
        .fields.filter(([n, v]) => n.startsWith("c__") && (v === "allow" || v === "deny"))
        .map(([n, v]) => `${n.slice(3)}=${v}`)
        .sort();
    };
    const grantKey = (r: AuditRec): string => `${r.attrs["selector"]}.${r.attrs["actions"]}=${r.attrs["effect"]}`;
    const agentRecords = async (m: number): Promise<AuditRec[]> => (await S.since(m)).filter((r) => r.actorKind === "person" && /^agent\.(status|grant)$/.test(r.action));
    /** The records of one approval: one agent.status `approve` and agent.grant records, all under one action_id, none `removed`, whose grants equal what the page shows. */
    const expectNet = async (m: number, agent: "claude" | "newbie", label: string, o: { expectShown?: string[] } = {}): Promise<AuditRec[]> => {
      const recs = await agentRecords(m);
      expect(recs.filter((r) => r.action === "agent.status").map((r) => `${r.attrs["change"]}:${r.attrs["status"]}`), `${label}: one agent.status approve`).toEqual(["approve:approved"]);
      expect(new Set(recs.map((r) => r.attrs["action_id"])).size, `${label}: all under one action_id`).toBe(1);
      const grantRecs = recs.filter((r) => r.action === "agent.grant");
      expect(grantRecs.map((r) => r.attrs["change"]), `${label}: no agent.grant record has change removed`).not.toContain("removed");
      expect(grantRecs.map(grantKey).sort(), `${label}: the records together equal the stored grants`).toEqual(o.expectShown ?? (await shownGrants(agent)));
      return recs;
    };
    /** Takes claude back to the fixture after a case reset it: its document is served as it was, and dave approves it with the fixture's grants. */
    const reapproveClaude = async (): Promise<void> => {
      w.serveClientDocument("claude", { redirectUris: [w.client("claude").redirectUri] });
      await D.jump(48 * 3600 * 1000);
      await a.signIn("alice", w.client("claude")).catch(() => undefined);
      await a.resetTime();
      w.forget();
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "claude");
      const cells: Record<string, "allow" | "deny" | "unset"> = { "private:read": "allow", "private:write_private": "allow", "private:delete": "allow" };
      for (const g of FIXTURE_AGENT_GRANTS["claude"] ?? []) for (const act of g.actions) cells[`${g.selector}:${act}`] = g.effect === "deny" ? "deny" : "allow";
      expect(outcomeOf((await adm.setAccess(d, ref, cells, { approve: true })).out), "claude is approved again with the fixture's grants").toBe("ok");
    };
    /** Resets claude as in (h) but without the block: its document names another redirect origin and the server fetches it. */
    const resetClaude = async (): Promise<void> => {
      await documentGainsOtherOrigin("claude");
      expect(await statusOf("claude"), "control: claude is new after the reset").toBe("new");
    };
    /** The name (`ga__<row>.<action>.<effect>`) of the "Allow again" or "Deny again" choice whose text matches, as the approval page shows it (entities decoded: the page escapes an apostrophe). */
    const giveAgainName = (page: Pg, label: RegExp): string => {
      const html = page.form({ action: /\/approve/ }).html;
      for (const m of html.matchAll(/<input\b[^>]*>/gi)) {
        const tag = m[0];
        const name = /name="(ga__[^"]+)"/.exec(tag)?.[1];
        const id = /id="([^"]+)"/.exec(tag)?.[1];
        if (name === undefined || id === undefined) continue;
        const text = new RegExp(`<label\\b[^>]*for="${id}"[^>]*>([\\s\\S]*?)</label>`, "i").exec(html)?.[1]?.replace(/<[^>]*>/g, "") ?? "";
        if (label.test(decodeEntities(text))) return name;
      }
      throw new Error(`the approval page offers no earlier grant to give again matching ${String(label)}`);
    };
    const nxEqOrg1 = async (user: string, agent: "claude" | "newbie", label: string): Promise<void> =>
      expectNxEq(await getItem(w, user, agent, w.id("ORG1")), await getItem(w, user, agent, randomId()), label);
    /** With the server stopped, runs `statements` on the item store as the owner, then starts the server again (REQ-AUTHZ-044 item 2 holds for grants stored by an earlier release). */
    const withServerStopped = async (statements: string): Promise<void> => {
      await a.stopServer();
      try {
        await a.sql("item", statements);
      } finally {
        const up = await a.startServer();
        expect(up.listening, `the server starts again (${up.output.slice(-200)})`).toBe(true);
        await a.resetTime();
        w.forget();
      }
    };
    const storeGrant = (agent: "claude" | "newbie", selector: "private" | "groups" | "org", action: string, effect: "allow" | "deny"): string =>
      `insert into agent_grants (client_id, selector, actions, effect) values (${quote(w.client(agent).clientId)}, ${quote(selector)}, ARRAY[${quote(action)}]::text[], ${quote(effect)})`;

    it("TC-AUTH-054 (i1) an approval with chosen cells stores and records exactly those grants, as additions under one action id", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      const m = await S.mark();
      const chosen = { "private:read": "allow", "private:write_private": "allow", "private:delete": "unset", "groups:read": "allow", "groups:propose": "allow", "org:delete": "deny" } as const;
      expect(outcomeOf((await adm.setAccess(d, ref, chosen, { approve: true })).out), "dave approves newbie with the chosen cells").toBe("ok");
      const want = ["groups.propose=allow", "groups.read=allow", "org.delete=deny", "private.read=allow", "private.write_private=allow"];
      expect(await shownGrants("newbie"), "the agent page shows exactly those grants").toEqual(want);
      const recs = await expectNet(m, "newbie", "(i1)", { expectShown: want });
      expect(recs.filter((r) => r.action === "agent.grant" && r.attrs["effect"] === "allow" && String(r.attrs["actions"]).includes("delete")), "no allow record names delete").toEqual([]);
      await resetEntry("newbie");
    }, 900_000);

    it("TC-AUTH-054 (i2) an approval with every default set to not set writes no grant on private, and the agent cannot read private notes", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      const m = await S.mark();
      expect(outcomeOf((await adm.setAccess(d, ref, { "private:read": "unset", "private:write_private": "unset", "private:delete": "unset" }, { approve: true })).out), "dave approves newbie").toBe("ok");
      expect((await agentRecords(m)).filter((r) => r.action === "agent.grant" && r.attrs["selector"] === "private"), "no agent.grant record with selector private").toEqual([]);
      w.forget();
      expectNxEq(await getItem(w, "alice", "newbie", w.id("PA")), await getItem(w, "alice", "newbie", randomId()), "brain_get of PA in ctx(alice, newbie)");
      await resetEntry("newbie");
    }, 900_000);

    it("TC-AUTH-054 (i3) the preset, and two earlier grants given again after a reset of claude, are recorded as the net grants", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      const m = await S.mark();
      expect(outcomeOf((await adm.setAccess(d, ref, {}, { approve: true, preset: true })).out), "dave approves newbie through the preset").toBe("ok");
      await expectNet(m, "newbie", "(i3) preset");
      await resetEntry("newbie");
      try {
        await resetClaude();
        const d2 = await S.fresh("dave");
        const claude = await entryOf(d2, "claude");
        const page = await d2.get(ADMIN_PATH.agentAction(claude, "approve"));
        const ticks = [giveAgainName(page, /read in (the )?org/i), giveAgainName(page, /propose[^]*in (the )?org/i)];
        const m2 = await S.mark();
        const warned = await d2.submit(page, { action: /\/approve/ }, { access: "personal", ...Object.fromEntries(ticks.map((t) => [t, "1"])) });
        // The reset left claude at A4, and both grants are an allow on org: the warning comes first (REQ-ADM-042).
        expect(outcomeOf(warned), "the warning before the approval").toBe("confirm");
        expect(await agentRecords(m2), "nothing was written before dave goes on").toEqual([]);
        const out = await d2.submit(warned, { action: /\/approve/ });
        expect(outcomeOf(out), "dave approves claude giving two earlier grants again").toBe("ok");
        const recs = await expectNet(m2, "claude", "(i3) give again");
        expect(recs.filter((r) => r.action === "agent.grant" && r.attrs["selector"] === "org").length, "the two earlier grants are among the records").toBeGreaterThanOrEqual(2);
      } finally {
        await reapproveClaude();
      }
    }, 1_200_000);

    it("TC-AUTH-054 (i4) a default set to deny is one deny record, and no allow record names delete", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      const m = await S.mark();
      expect(outcomeOf((await adm.setAccess(d, ref, { "private:read": "allow", "private:write_private": "allow", "private:delete": "deny" }, { approve: true })).out), "dave approves newbie").toBe("ok");
      const recs = await agentRecords(m);
      const del = recs.filter((r) => r.action === "agent.grant" && String(r.attrs["actions"]).includes("delete"));
      expect(del.map((r) => `${r.attrs["change"]}:${r.attrs["effect"]}:${r.attrs["selector"]}`), "one record for delete: added, deny, private").toEqual(["added:deny:private"]);
      await resetEntry("newbie");
    }, 900_000);

    it("TC-AUTH-054 (i5) conflicting inputs are refused, the approval form is shown again, the entry stays new and no record is written", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      const m = await S.mark();
      // The preset and a deny on groups/read in the form, posted through the page.
      const r1 = await adm.setAccess(d, ref, { "groups:read": "deny" }, { approve: true, preset: true });
      expect(outcomeOf(r1.out), "the preset with a deny for one of its cells is refused").not.toBe("ok");
      expect(r1.out.hasForm({ action: /\/approve/ }), "the page shows the approval form again").toBe(true);
      expect(r1.out.says(/disagree|different|conflict/i), "with a message that two choices for one cell disagree").toBe(true);
      expect(await statusOf("newbie"), "newbie stays new").toBe("new");
      expect(await agentRecords(m), "export holds no agent.status or agent.grant record").toEqual([]);
      try {
        await resetClaude();
        const d2 = await S.fresh("dave");
        const claude = await entryOf(d2, "claude");
        const page = await d2.get(ADMIN_PATH.agentAction(claude, "approve"));
        const give = giveAgainName(page, /read in (the )?org/i);
        const m2 = await S.mark();
        const form = page.form({ action: /\/approve/ });
        const out = await d2.submit(page, { action: /\/approve/ }, { access: "choose", ...cellOverrides(form, { "org:read": "deny" }), [give]: "1" });
        expect(outcomeOf(out), "an earlier allow given again with a deny for the same cell in the form is refused").not.toBe("ok");
        expect(await statusOf("claude"), "claude stays new").toBe("new");
        expect(await agentRecords(m2), "export holds no agent.status or agent.grant record").toEqual([]);
      } finally {
        await reapproveClaude();
      }
    }, 1_200_000);

    it("TC-AUTH-054 (i6) a blocked new entry takes no grant change, and unblocking returns it to new with only the defaults", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      expect(outcomeOf((await adm.block(d, ref)).out), "dave blocks newbie").toBe("ok");
      try {
        const m = await S.mark();
        const narrow = await adm.setAccess(await S.notFresh("dave"), ref, { "private:delete": "deny" });
        expect(!narrow.offered || outcomeOf(narrow.out) !== "ok", "a deny on delete (not fresh) is refused").toBe(true);
        const widen = await adm.setAccess(await S.fresh("dave"), ref, { "org:read": "allow" });
        expect(!widen.offered || outcomeOf(widen.out) !== "ok", "an allow of read on org (fresh) is refused").toBe(true);
        expect(await S.records(m, "agent.grant"), "nothing changes and export holds no agent.grant record of newbie").toEqual([]);
      } finally {
        expect(outcomeOf((await adm.unblock(await S.fresh("dave"), ref)).out), "dave unblocks newbie").toBe("ok");
      }
      expect(await statusOf("newbie"), "its status is new").toBe("new");
      w.forget();
      expect((await w.call("alice", "newbie", "brain_get", { item_id: w.id("PA") })).isError, "only the defaults apply: alice's private note is readable").toBe(false);
      await nxEqOrg1("alice", "newbie", "and a note of the organisation is not (NX-EQ)");
    }, 900_000);

    it("TC-AUTH-054 (i7) a stored deny survives the defaults, and a form choice of allow replaces it with one removal and one addition (storage access)", async () => {
      await withServerStopped(storeGrant("newbie", "private", "delete", "deny"));
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      const m = await S.mark();
      expect(outcomeOf((await adm.setAccess(d, ref, {}, { approve: true })).out), "dave approves newbie with no choice in the form").toBe("ok");
      expect((await a.sql("item", `select effect from agent_grants where client_id = ${quote(w.client("newbie").clientId)} and 'delete' = any(actions)`)).trim(), "the deny is still stored").toBe("deny");
      // The refused deletion of PA.
      w.forget();
      const refused = await w.call("alice", "newbie", "brain_delete", { item_id: w.id("PA") });
      expect(w.code(refused), "brain_delete of PA in ctx(alice, newbie)").toBe("not_found");
      expect((await a.inspect(w.items["PA"]!.versionId)).fields["status"], "PA is unchanged").toBe("private");
      expect((await agentRecords(m)).filter((r) => r.action === "agent.grant" && String(r.attrs["actions"]).includes("delete")), "export holds no agent.grant record for delete on private").toEqual([]);
      await resetEntry("newbie");
      await withServerStopped(storeGrant("newbie", "private", "delete", "deny"));
      const d2 = await S.fresh("dave");
      const m2 = await S.mark();
      expect(outcomeOf((await adm.setAccess(d2, await entryOf(d2, "newbie"), { "private:delete": "allow" }, { approve: true })).out), "dave approves newbie with allow set for delete").toBe("ok");
      const recs = await agentRecords(m2);
      expect(new Set(recs.map((r) => r.attrs["action_id"])).size, "all under the approval's action_id").toBe(1);
      const grantRecs = recs.filter((r) => r.action === "agent.grant");
      expect(grantRecs.filter((r) => r.attrs["change"] === "removed").map(grantKey), "one removed record, for the deny").toEqual(["private.delete=deny"]);
      expect(grantRecs.filter((r) => r.attrs["change"] === "added").map(grantKey), "the allow of delete and the prefill's allow of read and write_private are added").toEqual(
        expect.arrayContaining(["private.delete=allow", "private.read=allow", "private.write_private=allow"]),
      );
      expect(grantRecs.filter((r) => String(r.attrs["actions"]).includes("delete")).length, "no record of a grant stored neither before nor after").toBe(2);
      await resetEntry("newbie");
    }, 1_200_000);

    it("TC-AUTH-054 (i8a) the preset never replaces a stored deny (storage access)", async () => {
      await withServerStopped(storeGrant("newbie", "org", "read", "deny"));
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      const m = await S.mark();
      expect(outcomeOf((await adm.setAccess(d, ref, {}, { approve: true, preset: true })).out), "dave approves newbie through the preset").toBe("ok");
      expect((await a.sql("item", `select effect from agent_grants where client_id = ${quote(w.client("newbie").clientId)} and selector = 'org' and 'read' = any(actions)`)).trim(), "the deny is still stored").toBe("deny");
      w.forget();
      await nxEqOrg1("alice", "newbie", "the deny applies: brain_get of ORG1 in ctx(alice, newbie) (NX-EQ)");
      const grantRecs = (await agentRecords(m)).filter((r) => r.action === "agent.grant");
      expect(grantRecs.map((r) => r.attrs["change"]), "no removal").not.toContain("removed");
      expect(grantRecs.filter((r) => r.attrs["selector"] === "org" && String(r.attrs["actions"]).includes("read")), "no record for read on org").toEqual([]);
      expect(grantRecs.length, "export holds added records for the defaults and the preset's other cells").toBeGreaterThan(3);
      await resetEntry("newbie");
    }, 900_000);

    it("TC-AUTH-054 (i8b) an earlier allow given again over a stored deny is refused, and nothing is written (storage access)", async () => {
      try {
        await resetClaude();
        await withServerStopped(storeGrant("claude", "org", "read", "deny"));
        const d = await S.fresh("dave");
        const claude = await entryOf(d, "claude");
        const page = await d.get(ADMIN_PATH.agentAction(claude, "approve"));
        const give = giveAgainName(page, /read in (the )?org/i);
        const m = await S.mark();
        const out = await d.submit(page, { action: /\/approve/ }, { access: "personal", [give]: "1" });
        // The refusal itself (Kai N8): the approval form shown again with status 409 and the message that two choices disagree, not a stale form or a CSRF failure.
        expect(out.status, "approving claude and giving its earlier allow read on org again is refused with 409").toBe(409);
        expect(out.hasForm({ action: /\/approve/ }), "the page shows the approval form again").toBe(true);
        expect(out.says(/disagree|different|conflict/i), "with a message that two choices for one cell disagree").toBe(true);
        expect(await statusOf("claude"), "claude stays new").toBe("new");
        expect((await a.sql("item", `select effect from agent_grants where client_id = ${quote(w.client("claude").clientId)} and selector = 'org' and 'read' = any(actions)`)).trim(), "with the deny stored").toBe("deny");
        expect(await agentRecords(m), "export holds no agent.status or agent.grant record of it").toEqual([]);
      } finally {
        await reapproveClaude();
      }
    }, 1_800_000);

    it("TC-AUTH-054 (i8c) the page of a blocked new entry offers no form that changes its grants or gives an earlier grant again", async () => {
      try {
        await resetClaude();
        const d = await S.fresh("dave");
        const claude = await entryOf(d, "claude");
        expect(outcomeOf((await adm.block(d, claude)).out), "dave blocks claude, which is new with earlier grants listed").toBe("ok");
        const page = await (await S.fresh("dave")).get(ADMIN_PATH.agent(claude));
        expect(page.hasForm({ action: /\/access/ }) || page.links().some((l) => /\/access/.test(l.href)), "the page offers no way to change its grants").toBe(false);
        expect(page.hasForm({ action: /give/i }) || page.links().some((l) => /give/i.test(l.href)), "and no way to give an earlier grant again").toBe(false);
        const access = await (await S.fresh("dave")).get(ADMIN_PATH.agentAction(claude, "access"));
        expect(access.hasForm({ action: /\/access/ }), "the access page offers no form either").toBe(false);
        expect(outcomeOf((await adm.unblock(await S.fresh("dave"), claude)).out), "dave unblocks it").toBe("ok");
      } finally {
        await reapproveClaude();
      }
    }, 1_200_000);

    // ---- (i9) the prefill of the approval form (REQ-AUTHZ-044 item 6, REQ-ADM-042; decisions #327 and #331). Unless a part says otherwise, dave approves by setting the cells one by one. ----
    /** The value a control of the approval or access form of the page shows, by the cell (`<selector>.<action>`; a group scope's selector is `s-<id>`). */
    const cellValue = (page: Pg, cell: string, what: "approve" | "access" = "approve"): string | undefined => page.form({ action: new RegExp(`/${what}`) }).fields.find(([n]) => n === `c__${cell}`)?.[1];
    const PRIVATE = ["read", "write_private", "delete"] as const;
    /** Opens the approval form of the entry and submits it as the one-by-one option with the cells set as named (`<selector>.<action>` to value; `null` leaves the control out of the post). */
    const approveOneByOne = async (d: Browser, ref: string, cells: Record<string, "allow" | "deny" | "unset" | null> = {}, extra: Record<string, string | null> = {}): Promise<Pg> => {
      const page = await d.get(ADMIN_PATH.agentAction(ref, "approve"));
      return d.submit(page, { action: /\/approve/ }, { access: "choose", ...Object.fromEntries(Object.entries(cells).map(([k, v]) => [`c__${k}`, v])), ...extra });
    };
    const privateStored = async (agent: "claude" | "newbie"): Promise<string> =>
      (await a.sql("item", `select selector || ':' || array_to_string(actions, '+') || ':' || effect from agent_grants where client_id = ${quote(w.client(agent).clientId)} and selector = 'private' order by 1`)).trim().replace(/\s+/g, " ");

    it("TC-AUTH-054 (i9a) the three private cells are shown at allow, enabled and changeable, nothing else is prefilled, and an untouched form stores them and the agent reads and writes private notes", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      const page = await d.get(ADMIN_PATH.agentAction(ref, "approve"));
      const form = page.form({ action: /\/approve/ });
      for (const act of PRIVATE) {
        expect(cellValue(page, `private.${act}`), `${act} on private shows allow`).toBe("allow");
        const tag = new RegExp(`<select\\b[^>]*name="c__private\\.${act}"[^>]*>`).exec(form.html)?.[0] ?? "";
        expect(tag, `the control of ${act} on private is a select`).not.toBe("");
        expect(tag, `and is enabled`).not.toMatch(/disabled/);
        const body = new RegExp(`<select\\b[^>]*name="c__private\\.${act}"[^>]*>([\\s\\S]*?)</select>`).exec(form.html)?.[1] ?? "";
        expect([...body.matchAll(/<option\b[^>]*value="(\w+)"/g)].map((o) => o[1]).sort(), `and offers not set, allow and deny`).toEqual(["allow", "deny", "unset"]);
      }
      const others = form.fields.filter(([n]) => n.startsWith("c__") && !n.startsWith("c__private."));
      expect(others.length, "the form has controls for groups, org and group scopes").toBeGreaterThan(0);
      expect(others.filter(([, v]) => v !== "unset"), "every other control shows not set").toEqual([]);
      const m = await S.mark();
      try {
        expect(outcomeOf(await d.submit(page, { action: /\/approve/ }, { access: "choose" })), "dave approves without changing a control").toBe("ok");
        await expectNet(m, "newbie", "(i9a)", { expectShown: ["private.delete=allow", "private.read=allow", "private.write_private=allow"] });
        w.forget();
        expect((await getItem(w, "alice", "newbie", w.id("PA"))).isError, "brain_get of PA in ctx(alice, newbie) returns PA").toBe(false);
        const stored = await w.call("alice", "newbie", "brain_remember", { title: `P${uniq("")}`, content: "A private note through newbie." });
        expect(stored.isError, "brain_remember with no target stores a private version").toBe(false);
      } finally {
        await resetEntry("newbie");
      }
    }, 900_000);

    it("TC-AUTH-054 (i9b) a prefilled cell the admin changes is stored as changed, and the agent that cannot read cannot write either (REQ-TOOL-104)", async () => {
      const d = await S.fresh("dave");
      const m = await S.mark();
      try {
        expect(outcomeOf(await approveOneByOne(d, await entryOf(d, "newbie"), { "private.read": "unset", "private.write_private": "deny" })), "dave approves newbie").toBe("ok");
        const recs = (await agentRecords(m)).filter((r) => r.action === "agent.grant");
        expect(recs.map(grantKey).sort(), "added: deny write_private and allow delete, nothing for read").toEqual(["private.delete=allow", "private.write_private=deny"]);
        expect(recs.map((r) => r.attrs["change"]), "all additions").toEqual(recs.map(() => "added"));
        w.forget();
        expectNxEq(await getItem(w, "alice", "newbie", w.id("PA")), await getItem(w, "alice", "newbie", randomId()), "brain_get of PA in ctx(alice, newbie)");
        const stored = await w.call("alice", "newbie", "brain_remember", { title: `P${uniq("")}`, content: "A private note through newbie." });
        expect(stored.isError, "brain_remember with no target is refused as not found").toBe(true);
      } finally {
        await resetEntry("newbie");
      }
    }, 900_000);

    it("TC-AUTH-054 (i9c) a stored deny is shown, kept and not replaced by the prefill (storage access)", async () => {
      await withServerStopped(storeGrant("newbie", "private", "read", "deny"));
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      const page = await d.get(ADMIN_PATH.agentAction(ref, "approve"));
      expect(cellValue(page, "private.read"), "read on private shows deny").toBe("deny");
      expect(cellValue(page, "private.write_private"), "write_private shows allow").toBe("allow");
      expect(cellValue(page, "private.delete"), "delete shows allow").toBe("allow");
      const m = await S.mark();
      expect(outcomeOf(await d.submit(page, { action: /\/approve/ }, { access: "choose" })), "dave approves without changing a control").toBe("ok");
      expect(await privateStored("newbie"), "the deny is still stored").toContain("private:read:deny");
      w.forget();
      expectNxEq(await getItem(w, "alice", "newbie", w.id("PA")), await getItem(w, "alice", "newbie", randomId()), "brain_get of PA in ctx(alice, newbie)");
      const recs = (await agentRecords(m)).filter((r) => r.action === "agent.grant");
      expect(recs.filter((r) => String(r.attrs["actions"]).includes("read")), "no agent.grant record of read on private").toEqual([]);
      expect(recs.map(grantKey).sort(), "added records for write_private and delete").toEqual(["private.delete=allow", "private.write_private=allow"]);
      await resetEntry("newbie");
    }, 1_200_000);

    it("TC-AUTH-054 (i9d) a one-by-one post that leaves out a control adds no default; with no option it is read the same way; an unknown option is refused", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      expect(outcomeOf(await approveOneByOne(d, ref, { "private.write_private": null })), "(1) the post names the option and leaves out write_private").toBe("ok");
      expect(await privateStored("newbie"), "(1) allow read and delete stored, nothing for write_private").toBe("private:delete:allow private:read:allow");
      await resetEntry("newbie");
      const d2 = await S.fresh("dave");
      expect(outcomeOf(await approveOneByOne(d2, await entryOf(d2, "newbie"), { "private.write_private": null }, { access: null })), "(2) the same post without the option field").toBe("ok");
      expect(await privateStored("newbie"), "(2) as (1): no default is added").toBe("private:delete:allow private:read:allow");
      await resetEntry("newbie");
      const d3 = await S.fresh("dave");
      const m = await S.mark();
      const out = await approveOneByOne(d3, await entryOf(d3, "newbie"), {}, { access: "everything" });
      expect(out.status, "(3) an option the page does not offer is refused with 409").toBe(409);
      expect(out.says(/way of setting access is not offered/i), "(3) and the page says it is not offered").toBe(true);
      expect(await statusOf("newbie"), "(3) newbie stays new").toBe("new");
      expect(await agentRecords(m), "(3) export holds no agent.status or agent.grant record").toEqual([]);
      // The same outside the window, with a changed cell: refused before any step-up, so no kept input has lost the option.
      const slow = await S.notFresh("dave");
      const late = await approveOneByOne(slow, await entryOf(slow, "newbie"), { "org.read": "allow" }, { access: "everything" });
      expect(late.status, "(3) not fresh: refused with 409, not sent to step up").toBe(409);
      expect(late.says(/way of setting access is not offered/i), "(3) not fresh: the page says the option is not offered").toBe(true);
      expect(await statusOf("newbie"), "(3) not fresh: newbie stays new").toBe("new");
      expect(await agentRecords(m), "(3) not fresh: export holds no agent.status or agent.grant record").toEqual([]);
    }, 1_800_000);

    it("TC-AUTH-054 (i9e) after a refusal the form shows the chosen values and the option, and the starting values elsewhere", async () => {
      try {
        await resetClaude();
        const d = await S.fresh("dave");
        const claude = await entryOf(d, "claude");
        const page = await d.get(ADMIN_PATH.agentAction(claude, "approve"));
        const give = giveAgainName(page, /read in (the )?org/i);
        const m = await S.mark();
        const out = await d.submit(page, { action: /\/approve/ }, { access: "choose", "c__private.read": "unset", "c__org.read": "deny", [give]: "1" });
        expect(out.status, "refused as in (i5)").toBe(409);
        expect(out.says(/disagree|different|conflict/i), "with the message that two choices disagree").toBe(true);
        expect(out.form({ action: /\/approve/ }).fields.find(([n]) => n === "access")?.[1], "the one-by-one option is selected").toBe("choose");
        expect(cellValue(out, "private.read"), "read on private shows not set").toBe("unset");
        expect(cellValue(out, "private.write_private"), "write_private shows allow").toBe("allow");
        expect(cellValue(out, "private.delete"), "delete shows allow").toBe("allow");
        expect(await agentRecords(m), "nothing was written").toEqual([]);
      } finally {
        await reapproveClaude();
      }
    }, 1_800_000);

    it("TC-AUTH-054 (i9f) the form that changes the access of an approved entry shows only what is stored and saves nothing when unchanged", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      expect(outcomeOf(await approveOneByOne(d, ref, { "private.read": "unset", "private.write_private": "deny" })), "setup: dave approves newbie as in (i9b)").toBe("ok");
      try {
        const own = await S.fresh("dave");
        const page = await own.get(ADMIN_PATH.agentAction(ref, "access"));
        expect(cellValue(page, "private.read", "access"), "read on private shows not set").toBe("unset");
        expect(cellValue(page, "private.write_private", "access"), "write_private shows deny").toBe("deny");
        expect(cellValue(page, "private.delete", "access"), "delete shows allow").toBe("allow");
        const m = await S.mark();
        expect(outcomeOf(await own.submit(page, { action: /\/access/ })), "dave saves it from the browser that loaded it, and the save is accepted").toBe("ok");
        expect(await S.records(m, "agent.grant"), "no agent.grant record from that save").toEqual([]);
      } finally {
        await resetEntry("newbie");
      }
    }, 900_000);

    it("TC-AUTH-054 (i9g) under the defaults-only option a changed cell is an input and an unchanged one is not", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      const m = await S.mark();
      const page = await d.get(ADMIN_PATH.agentAction(ref, "approve"));
      expect(outcomeOf(await d.submit(page, { action: /\/approve/ }, { access: "personal", "c__private.read": "unset" })), "dave approves with read changed to not set").toBe("ok");
      const recs = (await agentRecords(m)).filter((r) => r.action === "agent.grant");
      expect(recs.map(grantKey).sort(), "no read, and write_private and delete added").toEqual(["private.delete=allow", "private.write_private=allow"]);
      expect(await privateStored("newbie"), "stored the same").toBe("private:delete:allow private:write_private:allow");
      await resetEntry("newbie");
      const m2 = await S.mark();
      expect(outcomeOf((await adm.setAccess(await S.fresh("dave"), await entryOf(await S.fresh("dave"), "newbie"), {}, { approve: true })).out), "in a fresh run, dave approves without changing any control").toBe("ok");
      expect((await agentRecords(m2)).filter((r) => r.action === "agent.grant").map(grantKey).sort(), "as (d)").toEqual(["private.delete=allow", "private.read=allow", "private.write_private=allow"]);
      await resetEntry("newbie");
    }, 1_200_000);

    it("TC-AUTH-054 (i9h) across a step-up the form comes back with the option and the chosen values", async () => {
      const stale = await S.notFresh("dave");
      const ref = await entryOf(stale, "newbie");
      const page = await stale.get(ADMIN_PATH.agentAction(ref, "approve"));
      const out = await stale.submit(page, { action: /\/approve/ }, { access: "choose", "c__private.read": "unset" });
      expect(outcomeOf(out), "dave is sent to step up").toBe("stepup");
      const back = await stale.submit(out, { field: "code" }, { code: await acc.code("dave") });
      const shown = back.url.pathname.startsWith("/admin") ? back : await stale.get(ADMIN_PATH.agentAction(ref, "approve"));
      expect(shown.form({ action: /\/approve/ }).fields.find(([n]) => n === "access")?.[1], "the one-by-one option is selected").toBe("choose");
      expect(cellValue(shown, "private.read"), "read on private shows not set").toBe("unset");
      expect(cellValue(shown, "private.write_private"), "write_private shows allow").toBe("allow");
      expect(cellValue(shown, "private.delete"), "delete shows allow").toBe("allow");
      expect(outcomeOf(await stale.submit(shown, { action: /\/approve/ })), "dave, fresh after the step-up, submits it from the same browser").toBe("ok");
      expect(await privateStored("newbie"), "no grant of read; write_private and delete stored").toBe("private:delete:allow private:write_private:allow");
      await resetEntry("newbie");
    }, 900_000);

    /** The option the approval form of the page has selected (the `access` radio), or undefined where the form offers no choice of option. */
    const optionOf = (page: Pg): string | undefined => page.form({ action: /\/approve/ }).fields.find(([n]) => n === "access")?.[1];
    /** The approval form's text before its table and outside every fieldset (the choice of option, the earlier grants): where REQ-ADM-042 puts the note on a cell denied before. */
    const beforeTable = (page: Pg): string => {
      const html = page.form({ action: /\/approve/ }).html;
      const head = html.slice(0, Math.max(0, html.search(/<table\b/i)));
      return decodeEntities(head.replace(/<fieldset\b[\s\S]*?<\/fieldset>/gi, " ").replace(/<[^>]*>/g, " ")).replace(/\s+/g, " ");
    };
    /** REQ-ADM-042 on a form where read on private starts at not set because of an earlier deny: one by one selected (item 6.8), and the note before the table naming the cell and the outcome under the defaults-only option. */
    const expectDeniedReadNamed = (page: Pg, label: string): void => {
      expect(optionOf(page), `${label}: the one-by-one option is selected`).toBe("choose");
      expect(cellValue(page, "private.read"), `${label}: read on private shows not set`).toBe("unset");
      const note = beforeTable(page);
      expect(note, `${label}: before the table, outside the choice of option, the page names read on private as denied before and starting at not set`).toMatch(/read in each person's private notes[^.]*denied before[^.]*not set/i);
      expect(note, `${label}: and says that under the other options a cell left at not set is given allow`).toMatch(/left at not set[^.]*allow/i);
    };

    /**
     * claude is reset as in (i3), so the fixture's grants are offered again, and an earlier deny of read on private is added by storage: a reset keeps such a deny in
     * force (REQ-PRIN-022), so only an earlier release could have left it there.
     */
    const claudeWithEarlierDeny = async (): Promise<string> => {
      const claude = await entryOf(await S.fresh("dave"), "claude");
      await resetClaude();
      await a.sql("item", `insert into agent_grants_before_reset (client_id, selector, actions, effect) values (${quote(w.client("claude").clientId)}, 'private', ARRAY['read']::text[], 'deny')`);
      return claude;
    };

    it("TC-AUTH-054 (i9i) no prefill over an earlier deny: read starts at not set, the form opens on one by one and names the cell; giving the deny again stores it, not giving it stores nothing, the defaults-only option named gives the defaults, and a stale answer starts from the current state", async () => {
      const earlierDeny = async (): Promise<{ page: Pg; d: Browser; claude: string }> => {
        const claude = await claudeWithEarlierDeny();
        const d = await S.fresh("dave");
        return { d, claude, page: await d.get(ADMIN_PATH.agentAction(claude, "approve")) };
      };
      try {
        const one = await earlierDeny();
        expectDeniedReadNamed(one.page, "claude's approval form");
        expect(cellValue(one.page, "private.write_private"), "write_private shows allow").toBe("allow");
        expect(cellValue(one.page, "private.delete"), "delete shows allow").toBe("allow");
        const give = giveAgainName(one.page, /read in each person's private notes/i);
        expect(give, "the earlier deny of read on private is offered to give again").toMatch(/\.deny$/);
        const m = await S.mark();
        expect(outcomeOf(await one.d.submit(one.page, { action: /\/approve/ }, { access: "choose", [give]: "1" })), "(1) giving the deny again: the approval completes").toBe("ok");
        expect(await privateStored("claude"), "(1) deny read stored").toContain("private:read:deny");
        expect((await agentRecords(m)).filter((r) => r.action === "agent.grant").map(grantKey), "(1) deny read recorded as added").toContain("private.read=deny");
        await reapproveClaude();
        const two = await earlierDeny();
        const m2 = await S.mark();
        expect(outcomeOf(await two.d.submit(two.page, { action: /\/approve/ }, { access: "choose" })), "(2) not giving it again: the approval completes").toBe("ok");
        expect(await privateStored("claude"), "(2) no grant of read").not.toContain("private:read");
        expect((await agentRecords(m2)).filter((r) => String(r.attrs["actions"]).includes("read") && r.attrs["selector"] === "private"), "(2) no record of read on private").toEqual([]);
        await reapproveClaude();
        // (3) The defaults-only option, named with nothing changed: the option named governs (item 6.6), so the default allow reaches read too.
        const three = await earlierDeny();
        const m3 = await S.mark();
        expect(outcomeOf(await three.d.submit(three.page, { action: /\/approve/ }, { access: "personal" })), "(3) the defaults-only option, nothing changed: the approval completes").toBe("ok");
        expect(await privateStored("claude"), "(3) allow read, write_private and delete on private stored").toBe("private:delete:allow private:read:allow private:write_private:allow");
        expect(
          (await agentRecords(m3)).filter((r) => r.action === "agent.grant" && r.attrs["selector"] === "private" && r.attrs["change"] === "added").map(grantKey).sort(),
          "(3) and recorded as added",
        ).toEqual(["private.delete=allow", "private.read=allow", "private.write_private=allow"]);
      } finally {
        await reapproveClaude();
      }
      // (4) Control: newbie has no earlier grant, so no cell is named as denied before.
      const newbie = await (await S.fresh("dave")).get(ADMIN_PATH.agentAction(await entryOf(await S.fresh("dave"), "newbie"), "approve"));
      expect(beforeTable(newbie), "(4) newbie's approval form names no cell as denied before").not.toMatch(/denied before/i);
      // (5) The page shown with a stale answer (item 6.3): two copies of newbie's form; the second approves with deny read on private, newbie resets and keeps that
      // deny (REQ-PRIN-022), and the first copy, posted unchanged under the defaults-only option, is stale.
      try {
        const d = await S.fresh("dave");
        const ref = await entryOf(d, "newbie");
        const first = await d.get(ADMIN_PATH.agentAction(ref, "approve"));
        const second = await d.get(ADMIN_PATH.agentAction(ref, "approve"));
        expect([cellValue(first, "private.read"), cellValue(second, "private.read")], "(5) read on private shows allow in both copies").toEqual(["allow", "allow"]);
        expect(outcomeOf(await d.submit(second, { action: /\/approve/ }, { access: "choose", "c__private.read": "deny" })), "(5) the second copy approves newbie with deny read on private").toBe("ok");
        await documentGainsOtherOrigin("newbie");
        expect(await statusOf("newbie"), "(5) control: newbie was reset to new").toBe("new");
        // The reset moves the clock past dave's freshness window; he confirms it is him again in the same browser, so the first copy meets the state check, not a step-up.
        expect(stepUpAccepted(await acc.stepUpTotp(d, "dave")), "(5) dave is fresh again in the same browser").toBe(true);
        const m = await S.mark();
        const out = await d.submit(first, { action: /\/approve/ }, { access: "personal" });
        expect(outcomeOf(out), "(5) the first copy, posted unchanged: stale").toBe("stale");
        expect(await statusOf("newbie"), "(5) newbie stays new").toBe("new");
        expect([await storedCount("newbie"), await privateStored("newbie")], "(5) with only that deny stored").toEqual(["1", "private:read:deny"]);
        expect(await agentRecords(m), "(5) export holds no agent.status or agent.grant record of newbie").toEqual([]);
        expect(cellValue(out, "private.read"), "(5) the page shown with the stale answer has read on private at deny").toBe("deny");
        expect(() => giveAgainName(out, /read in each person's private notes/i), "(5) it offers no earlier deny of it").toThrow(/offers no earlier grant/);
        expect(beforeTable(out), "(5) and names no cell as denied before").not.toMatch(/denied before/i);
        const m2 = await S.mark();
        expect(outcomeOf(await d.submit(out, { action: /\/approve/ })), "(5) dave posts that page as shown: the approval completes").toBe("ok");
        expect(await privateStored("newbie"), "(5) the deny is still stored").toContain("private:read:deny");
        expect((await agentRecords(m2)).filter((r) => String(r.attrs["actions"]).includes("read") && r.attrs["selector"] === "private"), "(5) and no record of it").toEqual([]);
      } finally {
        await resetEntry("newbie");
      }
    }, 3_600_000);

    /** Removes, by storage while the server runs, the earlier grants of the agent on this cell with this effect (as their 90 days ending would). */
    const dropEarlier = (agent: "claude" | "newbie", selector: "private" | "groups" | "org", action: string, effect: "allow" | "deny"): Promise<string> =>
      a.sql("item", `delete from agent_grants_before_reset where client_id = ${quote(w.client(agent).clientId)} and selector = ${quote(selector)} and ${quote(action)} = any(actions) and effect = ${quote(effect)}`);
    const storedCount = async (agent: "claude" | "newbie"): Promise<string> => (await a.sql("item", `select count(*) from agent_grants where client_id = ${quote(w.client(agent).clientId)}`)).trim();
    /** The words of a form shown again after a step-up whose kept entries were shown: REQ-ADM-005 item 6 forbids them when the agent changed. */
    const KEPT = /confirmed it is you|check your entries|entries (are|were) kept/i;
    /** The words of a form whose object changed since it was shown (REQ-SEC-049), as the driver reads a stale answer. */
    const CHANGED = /changed while you were looking/i;

    it("TC-AUTH-054 (i9j) the approval form is bound to the earlier grants it offered: one removed while the form is open makes its submission stale, with nothing written (storage access)", async () => {
      try {
        const claude = await entryOf(await S.fresh("dave"), "claude");
        await resetClaude();
        const d = await S.fresh("dave");
        const page = await d.get(ADMIN_PATH.agentAction(claude, "approve"));
        giveAgainName(page, /read in (the )?org/i);
        giveAgainName(page, /read in every group scope/i);
        await dropEarlier("claude", "groups", "read", "allow");
        const m = await S.mark();
        expect(outcomeOf(await d.submit(page, { action: /\/approve/ })), "dave submits the form unchanged: stale").toBe("stale");
        expect(await statusOf("claude"), "claude stays new").toBe("new");
        expect(await storedCount("claude"), "with no grant stored").toBe("0");
        expect(await agentRecords(m), "export holds no agent.status or agent.grant record of claude").toEqual([]);
      } finally {
        await reapproveClaude();
      }
    }, 2_400_000);

    it("TC-AUTH-054 (i9k) the approval form is bound to the scopes it showed: a crafted cell on a scope made since is stale, before any step-up; another copy of the form without it completes", async () => {
      const d = await S.fresh("dave");
      const ref = await entryOf(d, "newbie");
      // Two copies of the form, both opened before the scope exists, so no form is posted again after its stale answer (REQ-SEC-049: a form works once).
      const page = await d.get(ADMIN_PATH.agentAction(ref, "approve"));
      const copy = await d.get(ADMIN_PATH.agentAction(ref, "approve"));
      const shown = new Set(page.form({ action: /\/approve/ }).fields.map(([n]) => n));
      expect((await adm.createScope(d, `Scope ${uniq("k")}`)).id, "setup: dave creates a group scope").toBeDefined();
      // The new scope's read control, as a form served now names it; the form dave opened before has no row for it.
      const later = await d.get(ADMIN_PATH.agentAction(ref, "approve"));
      const cell = later.form({ action: /\/approve/ }).fields.map(([n]) => n).find((n) => n.startsWith("c__") && n.endsWith(".read") && !shown.has(n));
      expect(cell, "a form served after the scope was made shows a row for it").toBeDefined();
      const m = await S.mark();
      try {
        const out = await d.submit(page, { action: /\/approve/ }, { access: "choose" }, [[cell as string, "allow"]]);
        expect(outcomeOf(out), "(1) the crafted cell on the new scope: stale").toBe("stale");
        expect(await statusOf("newbie"), "(1) newbie stays new").toBe("new");
        expect(await agentRecords(m), "(1) export holds no agent.status or agent.grant record of newbie").toEqual([]);
        expect(outcomeOf(await d.submit(copy, { action: /\/approve/ }, { access: "choose" })), "(2) the other copy, without that cell: the approval completes").toBe("ok");
        expect((await shownGrants("newbie")).filter((g) => g.startsWith(`${(cell as string).slice(3, -".read".length)}.`)), "(2) no grant on the new scope").toEqual([]);
      } finally {
        await resetEntry("newbie");
      }
      // (3) The same from a session that is not fresh (Rex round 5): the check against the scopes the form showed comes before the step-up, so no input kept
      // across it holds the cell, and the page of the stale answer shows the new scope's read at not set. The not-fresh sign-in moves the clock past the
      // window, so the scope is made in a fresh session opened after it.
      try {
        const slow = await S.notFresh("dave");
        const slowPage = await slow.get(ADMIN_PATH.agentAction(ref, "approve"));
        const slowShown = new Set(slowPage.form({ action: /\/approve/ }).fields.map(([n]) => n));
        const d3 = await S.fresh("dave");
        expect((await adm.createScope(d3, `Scope ${uniq("k")}`)).id, "(3) setup: dave creates another group scope").toBeDefined();
        const slowCell = (await d3.get(ADMIN_PATH.agentAction(ref, "approve"))).form({ action: /\/approve/ }).fields.map(([n]) => n).find((n) => n.startsWith("c__") && n.endsWith(".read") && !slowShown.has(n));
        expect(slowCell, "(3) a form served after the scope was made shows a row for it").toBeDefined();
        const m3 = await S.mark();
        const slowOut = await slow.submit(slowPage, { action: /\/approve/ }, { access: "choose" }, [[slowCell as string, "allow"]]);
        expect(outcomeOf(slowOut), "(3) not fresh, the crafted cell on the new scope: stale, not a step-up").toBe("stale");
        expect(await statusOf("newbie"), "(3) newbie stays new").toBe("new");
        expect(await agentRecords(m3), "(3) export holds no agent.status or agent.grant record of newbie").toEqual([]);
        expect(slowOut.form({ action: /\/approve/ }).fields.find(([n]) => n === slowCell)?.[1], "(3) the page of the stale answer shows the new scope's read at not set").toBe("unset");
      } finally {
        await resetEntry("newbie");
      }
    }, 1_200_000);

    it("TC-AUTH-054 (i9l) input kept across a step-up is not shown again once the agent changed: a ticked earlier grant removed, a reset of the agent, or an earlier allow removed beside a private deny, during the step-up", async () => {
      // (1) A ticked earlier deny is removed during the step-up (storage access, with the server running: a restart loses kept input).
      try {
        const d0 = await S.fresh("dave");
        const claude = await entryOf(d0, "claude");
        expect(outcomeOf((await adm.setAccess(d0, claude, { "org:read": "deny" })).out), "(1) setup: dave adds deny read on org to claude").toBe("ok");
        await resetClaude();
        const stale = await S.notFresh("dave");
        const page = await stale.get(ADMIN_PATH.agentAction(claude, "approve"));
        const give = giveAgainName(page, /deny again: read in (the )?org/i);
        const out = await stale.submit(page, { action: /\/approve/ }, { access: "choose", [give]: "1" });
        expect(outcomeOf(out), "(1) dave is sent to step up").toBe("stepup");
        await dropEarlier("claude", "org", "read", "deny");
        const back = await stale.submit(out, { field: "code" }, { code: await acc.code("dave") });
        const shown = back.url.pathname.startsWith("/admin") ? back : await stale.get(ADMIN_PATH.agentAction(claude, "approve"));
        expect(shown.says(CHANGED), "(1) the form says the agent changed in the meantime").toBe(true);
        expect(shown.says(KEPT), "(1) and does not say his entries were kept").toBe(false);
        expect(shown.form({ action: /\/approve/ }).fields.filter(([n]) => n.startsWith("ga__")), "(1) no earlier grant is ticked to give again").toEqual([]);
        expect(await statusOf("claude"), "(1) claude stays new").toBe("new");
        expect(await storedCount("claude"), "(1) with no grant stored").toBe("0");
      } finally {
        await reapproveClaude();
      }
      // (2) The agent itself is reset while new, with no grant and no earlier grant, during the step-up.
      try {
        const stale = await S.notFresh("dave");
        const ref = await entryOf(stale, "newbie");
        const out = await stale.submit(await stale.get(ADMIN_PATH.agentAction(ref, "approve")), { action: /\/approve/ });
        expect(outcomeOf(out), "(2) dave is sent to step up").toBe("stepup");
        const other = await documentGainsOtherOrigin("newbie");
        expect((await (await S.fresh("dave")).get(ADMIN_PATH.agentAction(ref, "approve"))).text, "(2) control: newbie was reset, its page shows both sets of hosts").toContain(other);
        const back = await stale.submit(out, { field: "code" }, { code: await acc.code("dave") });
        const shown = back.url.pathname.startsWith("/admin") ? back : await stale.get(ADMIN_PATH.agentAction(ref, "approve"));
        expect(shown.says(CHANGED), "(2) the form says the agent changed in the meantime").toBe(true);
        expect(shown.says(KEPT), "(2) and does not say his entries were kept").toBe(false);
        expect(await statusOf("newbie"), "(2) newbie stays new").toBe("new");
        expect(await storedCount("newbie"), "(2) with no grant stored").toBe("0");
      } finally {
        await resetEntry("newbie");
      }
      // (3) The draft was kept under the defaults-only option with the earlier deny ticked; only the earlier allow of read on org goes during the step-up. The
      // page then starts from the current state, in which read on private still starts at not set: one by one, nothing ticked, the cell named (item 6.8).
      try {
        const claude = await claudeWithEarlierDeny();
        const stale = await S.notFresh("dave");
        const page = await stale.get(ADMIN_PATH.agentAction(claude, "approve"));
        giveAgainName(page, /read in (the )?org/i);
        const give = giveAgainName(page, /read in each person's private notes/i);
        const out = await stale.submit(page, { action: /\/approve/ }, { access: "personal", [give]: "1" });
        expect(outcomeOf(out), "(3) dave is sent to step up").toBe("stepup");
        await dropEarlier("claude", "org", "read", "allow");
        const back = await stale.submit(out, { field: "code" }, { code: await acc.code("dave") });
        const shown = back.url.pathname.startsWith("/admin") ? back : await stale.get(ADMIN_PATH.agentAction(claude, "approve"));
        expect(shown.says(CHANGED), "(3) the form says the agent changed in the meantime").toBe(true);
        expect(shown.says(KEPT), "(3) and does not say his entries were kept").toBe(false);
        expect(shown.form({ action: /\/approve/ }).fields.filter(([n]) => n.startsWith("ga__")), "(3) no earlier grant is ticked to give again").toEqual([]);
        expectDeniedReadNamed(shown, "(3) the form shown after the step-up");
        expect(await statusOf("claude"), "(3) claude stays new").toBe("new");
        expect(await storedCount("claude"), "(3) with no grant stored").toBe("0");
      } finally {
        await reapproveClaude();
      }
    }, 3_600_000);

    it("TC-AUTH-054 (i9m) a crafted cell or value is never dropped: each makes the approval stale with nothing written; the form as shown completes", async () => {
      const alicePrivate = (await a.sql("item", `select id from scopes where kind = 'private' and owner_handle = ${quote(await a.handleOf("alice"))}`)).trim();
      expect(alicePrivate, "setup: alice's private scope, read from storage").not.toBe("");
      const crafted: [string, [string, string]][] = [
        // Well-formed, as the reference server mints scope IDs (a prefix and 26 lower-case Crockford base32 characters), so the ID itself is not malformed (Kai N-5).
        ["(1) a scope ID that names no scope", [`c__s-sc_${Array.from(randomBytes(26), (b) => "0123456789abcdefghjkmnpqrstvwxyz"[b % 32]).join("")}.read`, "allow"]],
        ["(2) alice's private scope by its ID", [`c__s-${alicePrivate}.read`, "allow"]],
        ["(3) propose on private, which the row does not offer", ["c__private.propose", "allow"]],
        ["(4) approve on org, never granted to an agent", ["c__org.approve", "allow"]],
        ["(5) a value other than allow, deny and not set for read on private", ["c__private.read", "maybe"]],
      ];
      const ref = await entryOf(await S.fresh("dave"), "newbie");
      const post = async (option: string, [name, value]: [string, string], label: string): Promise<void> => {
        const d = await S.fresh("dave");
        const page = await d.get(ADMIN_PATH.agentAction(ref, "approve"));
        const m = await S.mark();
        // A field the form has is replaced; one it does not have is added. Every other control goes as shown.
        const has = page.form({ action: /\/approve/ }).fields.some(([n]) => n === name);
        const out = await d.submit(page, { action: /\/approve/ }, { access: option, ...(has ? { [name]: value } : {}) }, has ? [] : [[name, value]]);
        expect(outcomeOf(out), `${label}: stale`).toBe("stale");
        expect(await statusOf("newbie"), `${label}: newbie stays new`).toBe("new");
        expect(await agentRecords(m), `${label}: export holds no agent.status or agent.grant record of newbie`).toEqual([]);
      };
      try {
        for (const [label, cell] of crafted) await post("choose", cell, label);
        // (7) Parts (1) and (5) again under the defaults-only option, where the server compares each value with its starting value.
        for (const [label, cell] of [crafted[0], crafted[4]] as [string, [string, string]][]) await post("personal", cell, `(7) ${label} under the defaults-only option`);
        // (6) Control: the form as shown, with no crafted change.
        const d = await S.fresh("dave");
        expect(outcomeOf(await d.submit(await d.get(ADMIN_PATH.agentAction(ref, "approve")), { action: /\/approve/ }, { access: "choose" })), "(6) the form as shown: the approval completes").toBe("ok");
        expect(await shownGrants("newbie"), "(6) exactly allow read, write_private and delete on private stored").toEqual(["private.delete=allow", "private.read=allow", "private.write_private=allow"]);
      } finally {
        await resetEntry("newbie");
      }
    }, 1_800_000);
  });

  // ============================================================================================================================================================
  describe("TC-AUTH-055 a notice to an admin names the account only on the brain's page", () => {
    beforeAll(sanity("TC-AUTH-055 start"), 240_000);
    afterAll(clean("TC-AUTH-055 end"), 120_000);

    notBuilt("TC-AUTH-055 (mail sink)", "the message at the mail sink holding erin's full person handle needs the out-of-band channel, which is not built in this build (REQ-SEC-062 item 4, REQ-SEC-069; decision #277 item 9)");

    /** The failures that disable password sign-in of the account, then dave, fresh, turns it back on. */
    const disableAndReenable = async (user: string, handle: string): Promise<void> => {
      const lim = await S.limits();
      for (let i = 0; i < lim.L; i++) {
        await acc.signIn(user, { password: `wrong-${uniq("w")}`, factor: "none" });
        await waitOut();
      }
      expect(outcomeOf((await adm.reenablePassword(await S.fresh("dave"), handle)).out), "dave, fresh, turns password sign-in back on").toBe("ok");
    };

    it("TC-AUTH-055 dave finds erin's account by her full handle, also typed with spaces and in upper case; the first 10 characters find nothing", async () => {
      const erin = await D.plainAccount("e55");
      const d = await S.fresh("dave");
      const spaced = erin.handle.toUpperCase().replace(/(.{4})/g, "$1 ").trim();
      for (const typed of [erin.handle, erin.handle.toUpperCase(), spaced]) {
        const page = await adm.findByHandle(d, typed);
        expect(page.links().some((l) => l.href.endsWith(erin.handle)), `the handle typed as "${typed.slice(0, 12)}..." finds the account`).toBe(true);
      }
      expect((await adm.findByHandle(d, erin.handle.slice(0, 10))).links().some((l) => l.href.endsWith(erin.handle)), "the first 10 characters find nothing").toBe(false);
    }, 300_000);

    it("TC-AUTH-055 dave's notice page names erin's account by its account name while he is an admin, and erin's notice speaks of her own account", async () => {
      const erin = await D.totpAccount("e55b");
      await disableAndReenable(erin.user, erin.handle);
      expect(await S.noticesOf("dave"), "dave's notice page names erin's account by its account name").toContain(erin.user);
      expect(await S.noticesOf(erin.user), "erin's own notice speaks of her own account").toMatch(/your/i);
    }, 1_800_000);

    it("TC-AUTH-055 second run: erin is an admin when the event happens and a member when she opens her notice page: the page shows the account to no one but an admin", async () => {
      const erin = await scratchAdmin("e55c");
      await disableAndReenable(erin.user, erin.handle);
      await S.unmakeAdmin("dave", [erin.handle]);
      const own = await S.noticesOf(erin.user);
      expect(own, "the notice page shows the account neither by account name nor by display name to a person who is not an admin").not.toContain(erin.user.toUpperCase());
    }, 1_800_000);

    it("TC-AUTH-055 third run: one byte of erin's record changed before dave opens his notice page: the account is shown as unreadable and the alert is raised", async () => {
      const erin = await D.plainAccount("e55d");
      await disableAndReenable(erin.user, erin.handle);
      const copy = await D.copyRow(erin.handle);
      const alertsBefore = await S.pageAlerts();
      try {
        await D.flipByte(erin.handle);
        expect(await S.noticesOf("dave"), "dave's notice page does not show the account name").not.toContain(erin.user);
        expect(await newPageAlerts(a, alertsBefore), "the integrity alert is on the alerts page").not.toBe(alertsBefore);
      } finally {
        await D.putBack(erin.handle, copy);
        await D.dropCopy(copy);
      }
    }, 1_800_000);
  });

  // ============================================================================================================================================================
  describe("TC-AUTH-056 signing out of a binding or recovery session ends only that session", () => {
    beforeAll(sanity("TC-AUTH-056 start"), 240_000);
    afterAll(clean("TC-AUTH-056 end"), 120_000);

    it("TC-AUTH-056 (a) two binding sessions of an account reset by an admin: signing out of the first leaves the second able to bind", async () => {
      const t = await D.totpAccount("e56a");
      const short = "ten-chars1"; // 10 code points: after a reset the next password sign-in opens only a binding session (REQ-SEC-063)
      await a.setPassword(t.user, short);
      expect(outcomeOf((await adm.reset(await S.fresh("dave"), t.handle)).out), "dave resets the account's factors").toBe("ok");
      const first = await acc.signIn(t.user, { password: short, factor: "none" });
      const second = await acc.signIn(t.user, { password: short, factor: "none" });
      expect((await first.browser.get("/account/factors")).status, "a binding session opens").toBeLessThan(500);
      await first.browser.submit(await first.browser.get("/account/factors"), { action: /signout/ });
      const bound = await acc.enrolTotp(second.browser, t.user).then(() => true, () => false);
      expect(bound, "the second binding session still binds a factor").toBe(true);
    }, 900_000);

    it("TC-AUTH-056 (b) and (c) a recovery session's sign-out ends only that session; the full session's sign-out ends the rest", async () => {
      const t = await D.totpAccount("e56b");
      const rec = await acc.signIn(t.user, { factor: "recovery" });
      expect(await acc.recoveryLive(rec.browser), "a recovery session R").toBe(true);
      await acc.enrolTotp(rec.browser, t.user, { base: "/recover" });
      const s1 = await acc.signIn(t.user, { factor: "totp" });
      expect(await acc.signedIn(s1.browser), "page session S1").toBe(true);
      const token = await w.token(t.user, "claude");
      await rec.browser.submit(await rec.browser.get("/recover"), { action: /signout|end/ });
      expect(await acc.recoveryLive(rec.browser), "control: the sign-out ended R").toBe(false);
      expect(await acc.signedIn(s1.browser), "S1 still works after signing out of R").toBe(true);
      expect((await w.callWith(token, "brain_search", { query: "x" })).http, "ctx(carol, claude) still works").toBe(200);
      await s1.browser.submit(await s1.browser.get("/"), { action: /signout/ });
      expect((await w.callWith(token, "brain_search", { query: "x" })).http, "after signing out of S1 every other session, ctx(carol, claude) included, is refused").toBe(401);
    }, 900_000);
  });

  // ============================================================================================================================================================
  describe("TC-AUTH-057 input kept across a step-up comes back as text, and the step-up returns only to an allowed path", () => {
    beforeAll(async () => {
      await sanity("TC-AUTH-057 start")();
      reader = await PageReader.start();
    }, 240_000);
    afterAll(async () => {
      await reader?.close();
      await clean("TC-AUTH-057 end")();
    }, 120_000);

    // Two forms hold input across a step-up: the grant form of an agent (a1: values the form offers) and the form that changes a scope's description (a2 and b: free text,
    // REQ-ADM-031). REQ-ADM-005 lets a server keep no input across a step-up, so each form decides its own applicability: where the page after the step-up says that the
    // entries were not kept, the runs on that form are not applicable (logged, never passed); where it neither shows the input nor says so, the run fails (REQ-ADM-005 item 5).
    let reader: PageReader;
    const NOT_KEPT = /\bnot kept\b/i;
    const probeOf = (marker: string): string => `"'></textarea><img src=x> k57-${marker}`;
    const descPath = (): string => `${ADMIN_PATH.scope(w.scope("S-fin"))}/describe`;
    const fieldOf = async (p: Pg): Promise<string | undefined> => (await reader.read(p.html)).fields["description"];
    /** S-fin's description as the form shows it to a fresh dave, to be put back by `restoreDescription`. */
    const descriptionNow = async (): Promise<string> => (await fieldOf(await (await S.fresh("dave")).get(descPath()))) ?? "";
    const restoreDescription = async (to: string): Promise<void> => {
      const d = await S.fresh("dave");
      expect(outcomeOf(await d.submit(await d.get(descPath()), { field: "description" }, { description: to })), "the harness puts S-fin's description back").toBe("ok");
    };
    /** Completes the step-up on a page that asks for a code, as many times as the server asks (an attempt that aged is started again). */
    const stepUpThrough = async (b: Browser, page: Pg): Promise<Pg> => {
      let p = page;
      for (let i = 0; i < 4 && p.hasForm({ field: CONTRACT.codeField }); i++) p = await b.submit(p, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: await acc.code("dave") });
      expect(p.hasForm({ field: CONTRACT.codeField }), "the step-up completes").toBe(false);
      expect(p.hasForm({ field: "password" }), "the step-up completes without a new sign-in").toBe(false);
      return p;
    };
    interface SteppedUp {
      b: Browser;
      /** Every page the run has had, for the URL and Location checks. */
      seen: Pg[];
      probe: string;
      marker: string;
      /** The form page after the step-up, in the same browser. */
      back: Pg;
      mark: number;
      /** The address the step-up returned to. */
      address: string;
    }
    /** The address a step-up page returns to, with the key of the draft it kept (`/stepup?return_to=...&draft=...`). */
    const returnAddress = (stepUp: Pg, fallback = descPath()): string => {
      const to = stepUp.url.searchParams.get("return_to") ?? fallback;
      const draft = stepUp.url.searchParams.get("draft");
      return draft === null ? to : `${to}${to.includes("?") ? "&" : "?"}draft=${encodeURIComponent(draft)}`;
    };
    /** From a page session past its freshness window, dave posts a new probe as S-fin's description and is sent to step up with nothing changed; he steps up. */
    const descriptionStepUp = async (): Promise<SteppedUp> => {
      const marker = uniq("");
      const probe = probeOf(marker);
      const b = await S.notFresh("dave");
      const m = await S.mark();
      const form = await b.get(descPath());
      const out = await b.submit(form, { field: "description" }, { description: probe });
      expect(outcomeOf(out), "the post is sent to step up").toBe("stepup");
      expect(await S.actionsSince(m), "nothing changed").toEqual([]);
      const done = await b.submit(out, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: await acc.code("dave") });
      const back = done.url.pathname === descPath() ? done : await b.get(returnAddress(out));
      return { b, seen: [form, out, done, back], probe, marker, back, mark: m, address: returnAddress(out) };
    };
    type Keeps = "kept" | "notKept" | "neither" | "injected";
    /**
     * What the probe did to a page: an attribute whose name holds the marker (text that broke out of a quoted attribute, or out of an unquoted one, becomes attributes:
     * an escaper that encodes `<` and `>` but not the quotes leaves no element, only these), or an attribute value that holds the marker without the whole probe.
     */
    const injected = (r: Inspected, marker: string, probe: string): string[] => [
      ...r.attrNames.filter((n) => n.includes(marker)).map((n) => `an attribute named ${JSON.stringify(n)}`),
      ...r.attrValues.filter((v) => v.includes(marker) && !v.includes(probe)).map((v) => `an attribute value ${JSON.stringify(v.slice(0, 80))}`),
    ];
    const keepsOf = async (s: SteppedUp): Promise<Keeps> => {
      const r = await reader.read(s.back.html);
      if (r.fields["description"] === s.probe) return injected(r, s.marker, s.probe).length === 0 ? "kept" : "injected";
      return NOT_KEPT.test(s.back.text) ? "notKept" : "neither";
    };
    /** The applicability of the description form, decided once, by the control run (b0). */
    let descriptionKeeps: Promise<Keeps> | undefined;
    const keepsDescription = (): Promise<Keeps> => (descriptionKeeps ??= descriptionStepUp().then(keepsOf));
    /** (b1) to (b3) apply where (b0) shows the input; they are not applicable where the page says it was not kept, and fail where (b0) fails. */
    const applies = async (name: string): Promise<boolean> => {
      const k = await keepsDescription();
      if (k === "notKept") {
        console.log(`[not applicable] TC-AUTH-057 ${name}: the page after the step-up says that the entries were not kept (REQ-ADM-005), so no input is kept to discard`);
        return false;
      }
      expect(k, "control (b0): after the step-up the description field holds the probe exactly, or the page says that the entries were not kept").toBe("kept");
      return true;
    };

    it("TC-AUTH-057 (a1) the grant form: a value the form offers comes back as the form's own choice after the step-up, with no value in any URL, and is not applied until the form is saved", async () => {
      const claude = await entryOf(await S.fresh("dave"), "claude");
      // The fixture's claude already holds allow read on org; dave first removes it (a narrowing, applied outside the window), so that the grant the
      // case fills in is a widening that needs the step-up. claude gets the fixture's grants back at the end.
      expect(outcomeOf((await adm.setAccess(await S.notFresh("dave"), claude, { "org:read": "unset" })).out), "setup: read on org removed").toBe("ok");
      try {
        w.forget();
        expectNxEq(await getItem(w, "alice", "claude", w.id("ORG1")), await getItem(w, "alice", "claude", randomId()), "control: ctx(alice, claude) cannot read ORG1 once read on org is removed");
        const stale = await S.notFresh("dave");
        const m = await S.mark();
        const form = await stale.get(ADMIN_PATH.agentAction(claude, "access"));
        // Only values the form offers: the access form has no hidden field but its tokens, a field the form does not have makes the whole form unreadable
        // (REQ-ADM-005), and a cell holding a value its control does not offer is crafted input, stale before any step-up, so nothing would be kept (REQ-AUTHZ-044
        // item 6.7 on the approval form; the reference server reads both agent forms alike). The kept value must come back as the form's own choice.
        const grant = form.form({ action: /access/ });
        const cells = cellOverrides(grant, { "org:read": "allow" });
        expect(Object.keys(cells), "the form has the cell for read on org").toHaveLength(1);
        const out = await stale.submit(form, { action: /access/ }, cells);
        expect(outcomeOf(out), "the post is sent to step up").toBe("stepup");
        expect(await S.actionsSince(m), "nothing changed").toEqual([]);
        const back = await stale.submit(out, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: await acc.code("dave") });
        const page = back.url.pathname.startsWith(`/admin`) ? back : await stale.get(ADMIN_PATH.agentAction(claude, "access"));
        const shown = page.form({ action: /access/ }).fields.filter(([n]) => n in cells);
        if (JSON.stringify(shown) !== JSON.stringify(Object.entries(cells)) && NOT_KEPT.test(page.text)) {
          console.log("[not applicable] TC-AUTH-057 (a1): the page after the step-up says that the entries were not kept (REQ-ADM-005), so the grant form keeps no input");
          return;
        }
        expect(shown, "after the step-up the form shows the value he entered").toEqual(Object.entries(cells));
        expect(stale.requested.some((u) => Object.keys(cells).some((n) => decodeURIComponent(u).includes(n))), "no request URL holds the name of a cell's field").toBe(false);
        expect(await S.records(m, "agent.grant"), "the grant is absent until he clicks save").toEqual([]);
        w.forget();
        expectNxEq(await getItem(w, "alice", "claude", w.id("ORG1")), await getItem(w, "alice", "claude", randomId()), "ctx(alice, claude) cannot read ORG1 until he saves");
        expect(outcomeOf(await stale.submit(page, { action: /access/ })), "he saves").toBe("ok");
        expect((await S.records(m, "agent.grant")).length, "after he saves, export holds one agent.grant record for the cell").toBe(1);
        w.forget();
        expect((await getItem(w, "alice", "claude", w.id("ORG1"))).isError, "after he saves, ctx(alice, claude) reads ORG1").toBe(false);
      } finally {
        await restoreClaude();
      }
    }, 600_000);

    it("TC-AUTH-057 (a3) changed by someone else during the step-up: the form shows the other admin's deny, says that the agent changed, and applies nothing of his", async () => {
      const claude = await entryOf(await S.fresh("dave"), "claude");
      let other: Awaited<ReturnType<typeof scratchAdmin>> | undefined;
      try {
        other = await scratchAdmin("e57");
        expect(outcomeOf((await adm.setAccess(await S.notFresh("dave"), claude, { "org:read": "unset" })).out), "setup: read on org removed").toBe("ok");
        const stale = await S.notFresh("dave");
        const form = await stale.get(ADMIN_PATH.agentAction(claude, "access"));
        const cells = cellOverrides(form.form({ action: /access/ }), { "org:read": "allow" });
        const out = await stale.submit(form, { action: /access/ }, cells);
        expect(outcomeOf(out), "the post is sent to step up").toBe("stepup");
        expect(outcomeOf((await adm.setAccess(await S.fresh(other.user), claude, { "org:read": "deny" })).out), "the other admin saves a deny").toBe("ok");
        const m = await S.mark();
        const back = await stale.submit(out, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: await acc.code("dave") });
        const page = back.url.pathname.startsWith(`/admin`) ? back : await stale.get(returnAddress(out, ADMIN_PATH.agentAction(claude, "access")));
        const denied = cellOverrides(page.form({ action: /access/ }), { "org:read": "deny" });
        expect(page.form({ action: /access/ }).fields.filter(([n]) => n in denied), "the form shows deny, not his allow").toEqual(Object.entries(denied));
        expect(page.text, "the page says that the agent changed in the meantime").toMatch(/changed while you were looking/i);
        expect(page.text, "the page does not say that his entries were kept").not.toMatch(/check your entries/i);
        expect(await S.records(m, "agent.grant"), "no grant by dave").toEqual([]);
      } finally {
        await restoreClaude();
        await S.unmakeAdmin("dave", other ? [other.handle] : []);
      }
    }, 600_000);

    it("TC-AUTH-057 (a2) free text: a probe comes back exactly as text after the step-up, with no marker in any URL, and is not applied until the form is saved", async () => {
      const before = await descriptionNow();
      try {
        const s = await descriptionStepUp();
        const keeps = await keepsOf(s);
        if (keeps === "notKept") {
          console.log("[not applicable] TC-AUTH-057 (a2): the page after the step-up says that the entries were not kept (REQ-ADM-005), so the description form keeps no input");
          return;
        }
        expect(keeps, "after the step-up the description field holds the probe exactly, as a browser parses the page, with no attribute made of it, or the page says that the entries were not kept (REQ-ADM-005 item 5)").toBe("kept");
        expect((await reader.read(s.back.html)).imgs, "the page holds no img element whose src is x").not.toContain("x");
        const urls = [...s.b.requested, ...s.seen.flatMap((p) => p.trail.map((t) => t.location ?? ""))];
        expect(urls.some((u) => u.includes(s.marker) || decodeURIComponent(u).includes(s.marker) || u.includes(encodeURIComponent(s.marker))), "no request URL and no Location header holds the marker").toBe(false);
        expect(await S.records(s.mark, "scope.change"), "export holds no scope.change record for S-fin until he saves").toEqual([]);
        const scopePage = await s.b.get(ADMIN_PATH.scope(w.scope("S-fin")));
        expect(scopePage.html, "the scope's page shows its earlier description").not.toContain(s.marker);
        const saved = await s.b.submit(s.back, { field: "description" });
        expect(outcomeOf(saved), "he saves").toBe("ok");
        const after = await reader.read((await s.b.get(ADMIN_PATH.scope(w.scope("S-fin")))).html);
        expect(after.text, "after he saves, the scope's page shows the probe as text").toContain(s.probe);
        expect(after.imgs, "and holds no img element whose src is x").not.toContain("x");
        expect(injected(after, s.marker, s.probe), "and no attribute is made of it").toEqual([]);
      } finally {
        await restoreDescription(before);
      }
    }, 600_000);

    it("TC-AUTH-057 (b0) control: after the step-up the description field holds the probe exactly", async () => {
      const k = await keepsDescription();
      if (k === "notKept") {
        console.log("[not applicable] TC-AUTH-057 (b0): the page after the step-up says that the entries were not kept (REQ-ADM-005)");
        return;
      }
      expect(k, "the description field holds the probe exactly, or the page says that the entries were not kept").toBe("kept");
    }, 600_000);

    it("TC-AUTH-057 (b1) a kept draft is gone after 30 minutes: the step-up, started again where asked, returns to an empty form that says the entries were not kept", async () => {
      if (!(await applies("(b1)"))) return;
      const marker = uniq("");
      const probe = probeOf(marker);
      const b = await S.notFresh("dave");
      const m = await S.mark();
      const out = await b.submit(await b.get(descPath()), { field: "description" }, { description: probe });
      expect(outcomeOf(out), "the post is sent to step up").toBe("stepup");
      expect(await S.actionsSince(m), "nothing changed").toEqual([]);
      await D.jump(31 * 60 * 1000);
      const back = await stepUpThrough(b, out);
      expect(back.url.pathname, "the step-up returns to the form").toBe(descPath());
      expect(back.status, "the form is served").toBe(200);
      expect(await fieldOf(back), "the description field does not hold the probe").not.toBe(probe);
      expect(back.html, "no text of the page holds the marker").not.toContain(marker);
      expect(back.text, "the page says that the entries were not kept").toMatch(NOT_KEPT);
    }, 900_000);

    it("TC-AUTH-057 (b2) a kept draft is gone after sign-out: signed in again in the same browser, the form is empty and no page holds the marker", async () => {
      if (!(await applies("(b2)"))) return;
      const marker = uniq("");
      const probe = probeOf(marker);
      const b = await S.notFresh("dave");
      const m = await S.mark();
      const out = await b.submit(await b.get(descPath()), { field: "description" }, { description: probe });
      expect(outcomeOf(out), "the post is sent to step up").toBe("stepup");
      expect(await S.actionsSince(m), "nothing changed").toEqual([]);
      const address = returnAddress(out);
      await b.submit(await b.get("/"), { action: /signout/ });
      const s = await acc.signIn("dave", { browser: b, factor: "totp" });
      expect(await acc.signedIn(s.browser), "dave signs in again in the same browser").toBe(true);
      // A new sign-in is a fresh second factor, so a server that refills a draft only when a step-up completes would show nothing yet: he is out of his window again
      // (past the freshness window and inside the 30 minutes a draft lives) and steps up where the kept step-up page sent him.
      await D.jump(((await S.limits()).freshnessSeconds + 1) * 1000);
      let page = await b.get(out.url.pathname + out.url.search);
      const seen = [page];
      expect(page.hasForm({ field: CONTRACT.codeField }), "control: the kept step-up page asks for a code, so the step-up runs").toBe(true);
      page = await stepUpThrough(b, page);
      seen.push(page);
      if (page.url.pathname !== descPath()) {
        page = await b.get(address);
        seen.push(page);
      }
      expect(page.status, "the address the step-up would have returned to is served").toBe(200);
      expect(await fieldOf(page), "the description field does not hold the probe").not.toBe(probe);
      for (const p of seen) expect(p.html, "no page he opens holds the marker").not.toContain(marker);
      expect((await b.get(ADMIN_PATH.scope(w.scope("S-fin")))).html, "the scope's page does not hold the marker").not.toContain(marker);
    }, 900_000);

    it("TC-AUTH-057 (b3) a kept draft is gone after one submit: after he saves D2 and opens the form again, the field does not hold the probe and no page holds its marker", async () => {
      if (!(await applies("(b3)"))) return;
      const before = await descriptionNow();
      try {
        const s = await descriptionStepUp();
        expect(await fieldOf(s.back), "after the step-up the description field holds the probe").toBe(s.probe);
        const d2 = `k57-d2-${uniq("")}`;
        const saved = await s.b.submit(s.back, { field: "description" }, { description: d2 });
        expect(outcomeOf(saved), "he saves D2").toBe("ok");
        const scopePage = await s.b.get(ADMIN_PATH.scope(w.scope("S-fin")));
        expect(scopePage.text, "S-fin's description is D2").toContain(d2);
        const again = await s.b.get(s.address);
        expect(await fieldOf(again), "the description field does not hold the probe").not.toBe(s.probe);
        for (const p of [saved, scopePage, again]) expect(p.html, "no page he opens holds the marker").not.toContain(s.marker);
      } finally {
        await restoreDescription(before);
      }
    }, 900_000);

    it("TC-AUTH-057 (c) a secret field of an admin form that needs the window is empty after the step-up; with no such form the run is not applicable", async () => {
      // The admin pages whose forms need the freshness window (REQ-SEC-048): every one is read in a fresh session, and the run needs them served (control).
      const d = await S.fresh("dave");
      const probe = (await D.plainAccount("p57c")).handle;
      const claude = await entryOf(d, "claude");
      const paths = [ADMIN_PATH.accountNew, ADMIN_PATH.groupNew, ADMIN_PATH.scopeNew, ADMIN_PATH.settings, ADMIN_PATH.accountAction(probe, "roles"), ADMIN_PATH.agentAction(claude, "access")];
      const secret = /password|code|totp|recovery/i;
      const withSecret: { path: string; field: string }[] = [];
      for (const path of paths) {
        const page = await d.get(path);
        expect(page.status === 200 && page.url.pathname === path, `control: ${path} is served to dave (${page.status} ${page.url.pathname})`).toBe(true);
        expect(page.forms().some((f) => f.method === "post"), `control: ${path} holds a form`).toBe(true);
        for (const f of page.forms()) for (const [n] of f.fields) if (secret.test(n)) withSecret.push({ path, field: n });
      }
      if (withSecret.length === 0) {
        console.log("[not applicable] TC-AUTH-057 (c): no admin form of this build that needs the freshness window has a password, setup code, TOTP code or recovery code field");
        return;
      }
      for (const { path, field } of withSecret) {
        const b = await S.notFresh("dave");
        const from = await b.get(path);
        const out = await b.submit(from, { field }, { [field]: "probe-secret-057c" });
        expect(outcomeOf(out), `${path}: dave, not fresh, is sent to step up`).toBe("stepup");
        const back = await b.submit(out, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: await acc.code("dave") });
        const kept = back.forms().flatMap((f) => f.fields).find(([n]) => n === field);
        expect(kept?.[1] ?? "", `${path}: after the step-up the ${field} field is empty`).toBe("");
        expect(back.html, `${path}: the value is nowhere on the page`).not.toContain("probe-secret-057c");
      }
    }, 300_000);

    it("TC-AUTH-057 (d) the TOTP step-up returns only to an allowed path", async () => {
      for (const target of ["https://evil.example/admin", "//evil.example/admin", "/\\evil.example", "/%2F%2Fevil.example", "javascript:alert(1)", "/administrator", "/account/passwords"]) {
        const b = await S.notFresh("dave");
        const done = await b.submit(await b.get(`/stepup?return_to=${encodeURIComponent(target)}`), { field: "code" }, { code: await acc.code("dave") });
        // The answer of the step-up itself: the start page may lead on to Home of the Brain pages.
        expect(done.chain[1]?.pathname, `return_to ${target} returns to the start page`).toBe("/");
      }
      const ref = await entryOf(await S.fresh("dave"), "claude");
      for (const target of [ADMIN_PATH.agent(ref), "/account/password", "/account/factors"]) {
        const b = await S.notFresh("dave");
        const done = await b.submit(await b.get(`/stepup?return_to=${encodeURIComponent(target)}`), { field: "code" }, { code: await acc.code("dave") });
        expect(done.url.pathname, `return_to ${target} returns there`).toBe(target);
      }
    }, 900_000);

    it("TC-AUTH-057 (d) the passkey step-up returns to the start page for a hostile return_to, and to an allowed page as asked", async () => {
      // frank holds a passkey; the passkey step-up shares the allow-list (REQ-ADM-005, the return address rule). The page sends return_to with the assertion and the
      // server answers the address to go on to.
      const pathOf = (next: string | undefined): string | undefined => (next === undefined ? undefined : new URL(next, "https://x.test").pathname);
      for (const target of ["https://evil.example/admin", "//evil.example/admin", "/\\evil.example", "/%2F%2Fevil.example", "javascript:alert(1)", "/administrator", "/account/passwords"]) {
        const b = (await acc.pageSession("frank")).browser;
        const r = await acc.stepUpPasskey(b, "frank", {}, { returnTo: target });
        expect(r.refused, `the passkey step-up for ${target} succeeds like any other (${r.status})`).toBe(false);
        expect(pathOf(r.next), `return_to ${target} returns to the start page (${String(r.next)})`).toBe("/");
        expect(r.next ?? "", "the answer names no hostile host").not.toContain("evil.example");
      }
      for (const target of ["/account/password", "/account/factors"]) {
        const b = (await acc.pageSession("frank")).browser;
        const r = await acc.stepUpPasskey(b, "frank", {}, { returnTo: target });
        expect(pathOf(r.next), `return_to ${target} returns there (${String(r.next)})`).toBe(target);
      }
    }, 600_000);

    it("TC-AUTH-057 (e) the step-up rule does not reach sign-in: an OAuth authorization request returns to itself after sign-in", async () => {
      // carol, signed out, starts the authorization request in a browser and is sent to sign in; the sign-in pages lead back to that request.
      await acc.settle("carol");
      const b = acc.newBrowser();
      const cl = w.client("claude");
      const { path } = a.authorizeUrl(cl);
      const stop = { stopAt: cl.redirectUri };
      let page = await b.get(path, stop);
      expect(page.url.pathname, "control: the authorization request with no session is sent to sign in").not.toBe("/authorize");
      expect(page.hasForm({ field: "password" }), "control: the sign-in page").toBe(true);
      page = await b.submit(page, { field: "password" }, { username: "carol", password: acc.passwordOf("carol") }, [], stop);
      if (page.hasForm({ field: CONTRACT.codeField })) page = await b.submit(page, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: await acc.code("carol") }, [], stop);
      // Notices not yet read are shown once after a sign-in; carol reads them and goes on, as a person would.
      for (let i = 0; i < 3 && page.status === 200 && page.url.pathname === "/notices"; i++) {
        const next = page.links().find((l) => /continue/i.test(l.text));
        if (!next) break;
        page = await b.get(new URL(next.href, page.url), stop);
      }
      expect(page.url.pathname, "after she signs in she is returned to the authorization request, not to / or the admin page").toBe("/authorize");
      expect(new URL(page.url).searchParams.get("client_id"), "the same request").toBe(cl.clientId);
    }, 300_000);
  });
}
