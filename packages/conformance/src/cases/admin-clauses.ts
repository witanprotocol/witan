// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The slice 3 admin page clauses of cases the earlier slices built without them (plan Task 22): TC-AUTH-011 (admin revoke), 013 and 016 (the admin page), 030 (admin
// re-enable), 032 runs 3, 5, 7 and 8, 037 (a) (the admin page's own paths), TC-LEAK-022 (admin is not a superuser), 025 (scope IDs from the admin page), 081 (a) and (b) (the
// window on the admin page) and TC-CRYPT-006 (the alert) and 008 (the provider status). They sit together here, not in the files of their cases, so that each earlier case
// file keeps the text its slice reviewed; the case names are the ones the earlier files declared as not built. Written from the spec text; every role, grant and scope
// is made on the admin page, never through the seam. Clauses that need a setup this file does not build stay declared in the earlier files, with the reason reworded.
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ADMIN_PATH, nextPageHref, outcomeOf } from "../admin-driver.js";
import { FIXTURE_AGENT_GRANTS, keyForm } from "../fixture.js";
import { nameCanary } from "../grep.js";
import { confirmDeclass, confirmOnPage, deleteOnPage, propose, rejectOnPage, stateOf, uniq } from "./approval-support.js";
import { adminSupport } from "./admin-support.js";
import { firstDifference, withoutTable } from "./dir-support.js";
import { fixtureSanity, getItem, itemIdOf, randomId } from "./leak.js";
import { newPageAlerts, notBuilt } from "./support.js";
import { canaryBody, expectNxEq, resultIds, type World } from "./world.js";

export function adminClauseCases(w: World): void {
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
  const f1Hidden = async (token: string, label: string): Promise<void> => {
    expectNxEq(await w.callWith(token, "brain_get", { item_id: w.id("F1") }), await w.callWith(token, "brain_get", { item_id: randomId() }), label);
  };

  /**
   * claude's own document again, fetched past the cache lifetime: the entry resets once more (its hosts change back), and dave approves it with the fixture's
   * grants, so the next run and the sanity check start from the fixture (on the admin page, as every grant of this file).
   */
  const restoreClaude = async (): Promise<void> => {
    const original = w.client("claude");
    w.serveClientDocument("claude", { redirectUris: [original.redirectUri] });
    await D.jump(48 * 3600 * 1000);
    await a.signIn("alice", original).catch(() => undefined);
    await a.resetTime();
    w.forget();
    const cells: Record<string, "allow" | "deny" | "unset"> = {};
    for (const g of FIXTURE_AGENT_GRANTS["claude"] ?? []) for (const act of g.actions) cells[`${g.selector}:${act}`] = g.effect === "deny" ? "deny" : "allow";
    const d = await S.fresh("dave");
    const ref = (await adm.refOfClient(d, original.clientId)) as string;
    const approved = await adm.setAccess(d, ref, cells, { approve: true });
    if (!approved.offered) await adm.setAccess(await S.fresh("dave"), ref, cells, { confirm: true });
    w.forget();
  };

  /** TC-AUTH-032 third and fifth runs: claude's document gains a redirect URI, the server fetches it again, and the entry resets (REQ-PRIN-022). */
  const redirectRun = async (newUri: string, expectHost?: string): Promise<void> => {
    const original = w.client("claude");
    const token0 = await w.token("alice", "claude");
    expect((await w.callWith(token0, "brain_get", { item_id: w.id("F1") })).isError, "control: alice reads F1 through claude").toBe(false);
    w.serveClientDocument("claude", { redirectUris: [original.redirectUri, newUri] });
    try {
      await D.jump(48 * 3600 * 1000); // past the cache lifetime of the fetched document: the server fetches it again
      const tokens = await a.signIn("alice", original);
      await f1Hidden(tokens.access_token, "after the fetch, alice's session through claude cannot read F1");
      const d = await S.fresh("dave");
      const ref = (await adm.refOfClient(d, w.client("claude").clientId)) as string;
      expect(ref, "claude is listed").toBeDefined();
      const page = (await d.get(ADMIN_PATH.agent(ref))).text;
      expect(page, "the entry has status new").toMatch(/\bnew\b/i);
      expect(page, "the page lists the earlier grant").toMatch(/groups/i);
      expect(page, "and the new redirect host").toContain(expectHost ?? new URL(newUri).host);
      expect(outcomeOf((await adm.setAccess(await S.fresh("dave"), ref, {}, { approve: true })).out), "dave approves claude again").toBe("ok");
      w.forget();
      await f1Hidden((await a.signIn("alice", original)).access_token, "after re-approval alone, alice still cannot read F1");
      expect(outcomeOf((await adm.setAccess(await S.fresh("dave"), ref, { "groups:read": "allow" }, { confirm: true })).out), "dave grants read on groups again (through the warning step of a weak entry)").toBe("ok");
      w.forget();
      expect((await w.callWith((await a.signIn("alice", original)).access_token, "brain_get", { item_id: w.id("F1") })).isError, "alice reads F1 again").toBe(false);
    } finally {
      await restoreClaude();
    }
  };

  /** TC-AUTH-032 seventh and eighth runs: a deny on `private` survives the reset, in force before and after the approval that follows (REQ-PRIN-022, decision #380). */
  const keptDenyRun = async (blocked: boolean): Promise<void> => {
    const original = w.client("claude");
    const id = `'${original.clientId.replace(/'/g, "''")}'`;
    const stored = async (where: string): Promise<string> => (await a.sql("item", `select count(*) from agent_grants where client_id = ${id} and ${where}`)).trim();
    const DENY = "selector = 'private' and effect = 'deny' and actions = '{read}'";
    /** What holds in ctx(alice, claude) from the deny on, whatever the entry's status. */
    const expectDenied = async (token: string, label: string): Promise<void> => {
      expectNxEq(await w.callWith(token, "brain_get", { item_id: w.id("PA") }), await w.callWith(token, "brain_get", { item_id: randomId() }), `${label}: brain_get of PA`);
      expect(resultIds(await w.callWith(token, "brain_search", { query: canaryBody("PA"), limit: 50 })), `${label}: brain_search does not return PA`).not.toContain(w.id("PA"));
      expect(await stored(DENY), `${label}: the deny is stored`).toBe("1");
    };
    try {
      const d0 = await S.fresh("dave");
      const ref = (await adm.refOfClient(d0, original.clientId)) as string;
      expect(outcomeOf((await adm.setAccess(d0, ref, { "private:read": "deny" })).out), "setup: dave adds deny read on private to claude").toBe("ok");
      const removed = Number(await stored(`not (${DENY})`));
      let token = (await a.signIn("alice", original)).access_token;
      expect((await w.callWith(token, "brain_get", { item_id: w.id("F1") })).isError, "control: alice reads F1 through claude").toBe(false);
      await expectDenied(token, "control, before the reset");
      if (blocked) expect(outcomeOf((await adm.block(await S.fresh("dave"), ref)).out), "dave blocks claude").toBe("ok");
      const m = await S.mark();
      w.serveClientDocument("claude", { redirectUris: [original.redirectUri, `https://other${uniq("")}.example.test/cb`] });
      await D.jump(48 * 3600 * 1000); // past the cache lifetime of the fetched document
      if (blocked) await a.authorize(await a.login("bob"), original);
      else await a.signIn("bob", original);
      await a.resetTime();
      w.forget();
      const counted = await a.sql("item", `select counts::jsonb->>'grants_removed' from audit_records where seq > ${m} and action = 'agent.status' and attrs::jsonb->>'change' = 'reset'`);
      expect(counted.trim(), "one reset record, whose count leaves the kept deny out").toBe(String(removed));
      if (blocked) {
        const page = await (await S.fresh("dave")).get(ADMIN_PATH.agentAction(ref, "unblock"));
        expect(page.text, "the unblock page shows the deny among what applies again").toMatch(/denied: read in each person.s private notes/i);
        expect(outcomeOf((await adm.unblock(await S.fresh("dave"), ref)).out), "dave unblocks claude").toBe("ok");
        w.forget();
        token = (await a.signIn("alice", original)).access_token; // the block ended her session
      }
      expect((await a.sql("item", `select status from agents where client_id = ${id}`)).trim(), "claude has status new").toBe("new");
      await expectDenied(token, "after the reset");
      await f1Hidden(token, "after the reset, F1");
      expect((await w.callWith(token, "brain_remember", { title: `P${uniq("")}`, content: "A private note through claude." })).isError, "after the reset, a private write by alice succeeds").toBe(false);
      const d = await S.fresh("dave");
      const form = (await d.get(ADMIN_PATH.agentAction(ref, "approve"))).form({ action: /\/approve/ });
      expect(form.fields.find(([n]) => n === "c__private.read")?.[1], "the approval form shows read on private at deny").toBe("deny");
      expect(form.html, "and does not offer that deny to give again").not.toMatch(/name="ga__private\./);
      const m2 = await S.mark();
      expect(outcomeOf((await adm.setAccess(d, ref, {}, { approve: true })).out), "dave approves claude without changing the form").toBe("ok");
      const grants = (await S.records(m2, "agent.grant")).map((r) => `${r.attrs["change"]} ${r.attrs["selector"]} ${r.attrs["effect"]} ${r.attrs["actions"]}`).sort();
      expect(grants, "records for write_private and delete on private only, none for the deny").toEqual(["added private allow delete", "added private allow write_private"]);
      await expectDenied(token, "after the approval");
    } finally {
      await adm.unblock(await S.fresh("dave"), (await adm.refOfClient(await S.fresh("dave"), original.clientId)) as string).catch(() => undefined);
      await restoreClaude();
    }
  };

  describe("TC-AUTH admin page clauses of earlier cases", () => {
    beforeAll(sanity("admin clauses start"), 240_000);
    afterAll(clean("admin clauses end"), 120_000);

    it("TC-AUTH-011 admin revoke: after dave revokes alice's sessions on the admin page the next request in ctx(alice, claude) is refused (REQ-SEC-013, 016)", { timeout: 600_000 }, async () => {
      const token = await w.token("alice", "claude");
      expect((await w.callWith(token, "brain_search", { query: "x" })).http, "control: the token works").toBe(200);
      const out = await adm.revokeSessions(await S.fresh("dave"), await w.handle("alice"));
      expect(outcomeOf(out.out), "the admin page revokes the sessions").toBe("ok");
      expect((await w.callWith(token, "brain_search", { query: "x" })).http, "the next request is refused").toBe(401);
      w.forget();
    });

    it("TC-AUTH-013 admin page: dave sees the new agent on the admin page, with the status new (REQ-AUTHZ-012)", { timeout: 600_000 }, async () => {
      await a.signIn("alice", w.client("newbie")).catch(() => undefined);
      const d = await S.fresh("dave");
      const ref = await adm.refOfClient(d, w.client("newbie").clientId);
      expect(ref, "the agents page lists the never-seen client").toBeDefined();
      expect((await d.get(ADMIN_PATH.agent(ref as string))).text, "with the status new").toMatch(/\bnew\b/i);
    });

    it("TC-AUTH-030 admin re-enable: after the sign-in failures disable password sign-in dave turns it back on and the account signs in with the same factors (REQ-SEC-062 item 1, 080)", { timeout: 1_800_000 }, async () => {
      const lim = await S.limits();
      const erin = await D.totpAccount("e30");
      for (let i = 0; i < lim.L; i++) {
        await acc.signIn(erin.user, { password: `wrong-${uniq("w")}`, factor: "none" });
        await D.jump((lim.longestWaitSeconds + 1) * 1000);
      }
      expect(await acc.signedIn((await acc.signIn(erin.user, { password: erin.password, factor: "totp" })).browser), "control: password sign-in is disabled").toBe(false);
      const m = await S.mark();
      expect(outcomeOf((await adm.reenablePassword(await S.fresh("dave"), erin.handle)).out), "dave turns password sign-in back on").toBe("ok");
      expect((await S.records(m, "account.password_reenable")).length, "export holds account.password_reenable").toBe(1);
      expect(await acc.signedIn((await acc.signIn(erin.user, { password: erin.password, factor: "totp" })).browser), "the account signs in again with the same factors").toBe(true);
    });

    it("TC-AUTH-030 (c), (g) account comparison and audit: dave's re-enable leaves erin's factors, roles and groups as they were and creates no account, and is in the audit log; the re-enable with no session or with erin's own session is refused (REQ-SEC-062 items 1 and 4)", { timeout: 1_800_000 }, async () => {
      const lim = await S.limits();
      const erin = await D.totpAccount("e30c");
      const d0 = await S.fresh("dave");
      const g = await adm.createGroup(d0, `G30c ${uniq("")}`);
      expect(g.id, "setup: a group for erin").toBeDefined();
      await adm.addMember(d0, g.id as string, erin.handle, erin.user);
      /** The roles, groups and second factors the admin page shows for erin, and the number of accounts the item store holds. */
      const snapshot = async (): Promise<{ roles: string; groups: string[]; factors: string; accounts: string }> => {
        const p = await (await S.fresh("dave")).get(ADMIN_PATH.account(erin.handle));
        const section = (h: string): string => (p.html.split(new RegExp(`<h2[^>]*>${h}</h2>`, "i"))[1] ?? "").split(/<h2\b/i)[0]?.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim() ?? "";
        return {
          roles: section("Roles"),
          groups: [...new Set([...p.html.matchAll(/href="\/admin\/groups\/([^"/?#]+)"/g)].map((x) => x[1] as string))].sort(),
          factors: /Second factors:[^.]*\./.exec(p.text)?.[0] ?? "",
          accounts: (await a.sql("item", "select count(*) from account_records")).trim(),
        };
      };
      const before = await snapshot();
      expect(before.groups, "control: the page lists erin's group").toContain(g.id);
      expect(before.factors, "control: the page lists erin's authenticator app").toMatch(/Authenticator app/);
      const own = (await acc.signIn(erin.user, { password: erin.password, factor: "totp" })).browser; // erin's own page session, made before the failures
      for (let i = 0; i < lim.L; i++) {
        await acc.signIn(erin.user, { password: `wrong-${uniq("w")}`, factor: "none" });
        await D.jump((lim.longestWaitSeconds + 1) * 1000);
      }
      const disabled = async (): Promise<boolean> => !(await acc.signedIn((await acc.signIn(erin.user, { password: erin.password, factor: "totp" })).browser));
      expect(await disabled(), "control: password sign-in is disabled").toBe(true);
      // (g) the admin re-enable with no session and with erin's own session: dave's form, sent without his cookie, and posted from erin's browser.
      const path = ADMIN_PATH.accountAction(erin.handle, "reenable");
      const page = await (await S.fresh("dave")).get(path);
      const form = page.form({ action: /reenable/ });
      const body = new URLSearchParams(form.fields.map(([n, v]) => [n, v ?? ""]));
      const m0 = await S.mark();
      const anon = await a.request(new URL(form.action || path, page.url).pathname, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body });
      expect(anon.status >= 300, `the re-enable with no session is refused (${anon.status})`).toBe(true);
      const byErin = await own.postForm(new URL(form.action || path, page.url), form.fields.map(([n, v]) => [n, v ?? ""] as [string, string]));
      expect(outcomeOf(byErin), "the re-enable from erin's own session is refused").not.toBe("ok");
      expect(await S.actionsSince(m0), "neither changes anything: no record").toEqual([]);
      expect(await disabled(), "and password sign-in stays disabled").toBe(true);
      // (c) dave's re-enable.
      const m = await S.mark();
      expect(outcomeOf((await adm.reenablePassword(await S.fresh("dave"), erin.handle)).out), "dave turns password sign-in back on").toBe("ok");
      const recs = await S.records(m, "account.password_reenable");
      expect(recs.length, "the re-enable is in the audit log").toBe(1);
      expect(recs[0]?.actor, "with dave as actor").toBe(await w.handle("dave"));
      expect(await snapshot(), "erin's roles, groups and factors are unchanged, and no account was created").toEqual(before);
      expect(await acc.signedIn((await acc.signIn(erin.user, { password: erin.password, factor: "totp" })).browser), "erin's previous password and factor sign her in").toBe(true);
    });

    it("TC-AUTH-032 third run: a redirect URI on a new host resets claude: status new, no read of F1, the admin page lists the earlier grant, and approval alone grants nothing (REQ-PRIN-022)", { timeout: 1_800_000 }, async () => {
      await redirectRun("https://other.example.test/cb");
    });

    it("TC-AUTH-032 fifth run: only the port of claude's redirect URI changes: the same reset, and the admin page shows both hosts with the port (REQ-PRIN-012, 022)", { timeout: 1_800_000 }, async () => {
      const u = new URL(w.client("claude").redirectUri);
      u.port = "8446";
      await redirectRun(u.toString(), u.host);
    });

    it("TC-AUTH-032 seventh run: a deny on private survives the reset of claude, in force while it is new and after an approval that changes nothing (REQ-PRIN-022, REQ-AUTHZ-012, 016, 044)", { timeout: 1_800_000 }, async () => {
      await keptDenyRun(false);
    });

    it("TC-AUTH-032 eighth run: the same with claude blocked before its document changes and unblocked after it (REQ-PRIN-022, REQ-AUTHZ-044)", { timeout: 1_800_000 }, async () => {
      await keptDenyRun(true);
    });

    it("TC-AUTH-037 (a) admin page: dave, on the admin page, binds no factor or passkey for carol2, and every page and form that takes her handle offers none (REQ-SEC-076, 078)", { timeout: 900_000 }, async () => {
      const carol2 = await D.plainAccount("c37");
      const d = await S.fresh("dave");
      const m = await S.mark();
      const noticesBefore = await S.noticesOf(carol2.user);
      let served = 0;
      for (const what of [undefined, "setup-code", "reset", "reenable", "signout", "turn-off", "turn-on", "roles"] as const) {
        const path = what === undefined ? ADMIN_PATH.account(carol2.handle) : ADMIN_PATH.accountAction(carol2.handle, what);
        const page = await d.get(path);
        if (page.status === 200 && page.url.pathname === path) served++;
        for (const f of page.forms()) expect(f.action, `${page.url.pathname}: no form binds a factor or a passkey`).not.toMatch(/factor|totp|passkey|enrol|bind|register/i);
      }
      // Control: the pages are the admin pages of carol2's account, served to dave, with forms that act on her account.
      const own = await d.get(ADMIN_PATH.account(carol2.handle));
      expect(own.status === 200 && own.url.pathname === ADMIN_PATH.account(carol2.handle), "control: dave opens carol2's account page").toBe(true);
      expect(own.text, "control: the page names carol2").toContain(carol2.user);
      expect(served, "control: the account page and its action pages are served").toBeGreaterThanOrEqual(3);
      expect((await d.get(ADMIN_PATH.accountAction(carol2.handle, "roles"))).forms().some((f) => f.action.includes(carol2.handle)), "control: the roles page holds a form for her account").toBe(true);
      // dave's admin session posts the binding forms of the account pages, naming carol2's account.
      for (const path of ["/account/factors", "/account/totp", "/account/passkeys", "/account/passkey"]) {
        const page = await d.get(path);
        for (const f of page.forms().filter((x) => /totp|passkey|factor|enrol|register/i.test(x.action))) {
          await d.postForm(f.action || path, [...f.fields.map(([n, v]) => [n, v ?? ""] as [string, string]), ["handle", carol2.handle], ["person", carol2.handle], ["account", carol2.user]]).catch(() => undefined);
        }
      }
      expect(await acc.signedIn((await acc.signIn(carol2.user, { password: carol2.password, factor: "none" })).browser), "carol2 still signs in with her password alone: no factor was bound").toBe(true);
      expect((await S.since(m)).filter((r) => /^factor\./.test(r.action)), "no factor record was written").toEqual([]);
      expect(await S.noticesOf(carol2.user), "and carol2 has no new notice").toBe(noticesBefore);
    });
  });

  describe("TC-LEAK and TC-CRYPT admin page clauses of earlier cases", () => {
    beforeAll(sanity("admin clauses (leak, crypt) start"), 240_000);
    afterAll(clean("admin clauses (leak, crypt) end"), 120_000);

    it("TC-LEAK-022 admin page: dave opens every scope and the audit view and the pages show no title, content or ID of PA, PB, F1, SA1 or PF (REQ-PRIN-018)", { timeout: 600_000 }, async () => {
      const d = await S.fresh("dave");
      const pages = [await d.get(ADMIN_PATH.scopes), await d.get(ADMIN_PATH.audit)];
      for (const id of await adm.scopeIds(d)) pages.push(await d.get(ADMIN_PATH.scope(id)));
      const secrets = ["PA", "PB", "F1", "SA1", "PF"].flatMap((k) => [w.id(k), w.items[k]?.versionId ?? "", `CANARY-${k}`]).filter((s) => s !== "");
      for (const p of pages) for (const s of secrets) expect(p.html.includes(s), `${p.url.pathname} shows nothing of ${s.slice(0, 14)}`).toBe(false);
    });

    /** The row of this action on the audit page of `user`, without its time: found by its place among the entries about notes, newest first. */
    const entryFor = async (user: string, action: string): Promise<string> => {
      const order = (await a.sql("item", `select f.action_id from (select distinct on (action_id) action_id, time_text from audit_records order by action_id, seq) f
        where exists (select 1 from audit_records r where r.action_id = f.action_id and r.action like 'version.%') order by f.time_text collate "C" desc, f.action_id collate "C" desc`)).trim().split("\n");
      let at = order.indexOf(action);
      expect(at, "the log holds the action").toBeGreaterThanOrEqual(0);
      const b = await S.fresh(user);
      for (let page = await adm.auditPage(b, { what: "versions" }); ; ) {
        const entries = [...page.html.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/g)].map((x) => x[1] as string).filter((x) => x.includes("<td"));
        const row = entries[at];
        if (row !== undefined) return row.replace(/<time\b[\s\S]*?<\/time>/g, "TIME");
        const next = nextPageHref(page);
        expect(entries.length > 0 && next !== undefined, `${user}'s audit page lists the action`).toBe(true);
        at -= entries.length;
        page = await b.get(next as string);
      }
    };

    it("TC-AUD-006 second run: the entry of a rejection tells an admin only of their own note that came back (REQ-AUD-051)", { timeout: 1_200_000 }, async () => {
      // The two deployments of the case are two rejections in this one: without and with the notes H and C. An account of this case with a second factor stands for
      // hana, who has none and could not open the admin page.
      const hana = await D.totpAccount("hana", { groups: ["G-fin"] });
      const carol2 = await D.plainAccount("carol2", { groups: ["G-fin"] });
      const fin = w.scope("S-fin");
      for (const u of [hana, carol2]) await a.addSteward(fin, u.user);
      /** alice's P, rejected by carol, and the notes that were written from it. The ID of the action. */
      const rejection = async (readers: string[]) => {
        await w.quiesceReads(600);
        const p = await propose(w, "alice", "S-fin");
        const built = [];
        for (const user of readers) {
          expect((await getItem(w, user, "claude", p.itemId)).isError, `${user} reads P`).toBe(false);
          built.push(await propose(w, user, "org"));
        }
        const m = await S.mark();
        await rejectOnPage(await S.fresh("carol"), p.marker);
        for (const x of [p, ...built]) expect(await stateOf(w, x), `${x.title} is private again`).toBe("private");
        const recs = (await S.since(m)).filter((r) => r.action.startsWith("version."));
        const action = (await a.sql("item", `select distinct action_id from audit_records where seq > ${String(m)} and action = 'version.reject'`)).trim();
        return { p, built, recs, action };
      };
      try {
        const alone = await rejection([]);
        const both = await rejection([hana.user, carol2.user]);
        const [h] = both.built as [(typeof both.built)[number]];
        expect(both.recs.filter((r) => r.action === "version.system_reject").map((r) => r.refs.filter(([t]) => t === "version").map(([, id]) => id)).sort(), "the log holds one record for H and one for C").toEqual(both.built.map((x) => [x.versionId]).sort());
        await S.makeAdmin(await S.fresh("dave"), hana.user);
        const without = await entryFor("dave", alone.action);
        const daves = await entryFor("dave", both.action);
        expect(without, "control: the row is the rejection").toMatch(/rejected/);
        expect(daves, "dave's entry is the same in both").toBe(without);
        const hanas = await entryFor(hana.user, both.action);
        expect(hanas, "hana reads that a note came back").toMatch(/returned/);
        expect(hanas, "control: the other rejection returned none of hers").not.toBe(await entryFor(hana.user, alone.action));
        expect(hanas.match(/returned/g), "and of one line, hers").toHaveLength(1);
        for (const x of both.built) for (const s of [x.itemId, x.versionId, x.marker]) expect(hanas + daves, "no ID and no title").not.toContain(s);
        // With no other note built on P, her entry is the same: no sign of C.
        const hers = await rejection([hana.user]);
        expect(hanas, "and no sign that there was another").toBe(await entryFor(hana.user, hers.action));

        const again = await w.call(hana.user, "claude", "brain_propose", { item_id: h.itemId, target_scope_id: w.scope("org") });
        expect(again.isError, again.text).toBe(false);
        await confirmDeclass(await S.fresh("carol"), h.marker);
        await confirmOnPage(await S.fresh("dave"), h.marker);
        expect(await stateOf(w, h), "H is published").toBe("published");
        expect((await getItem(w, "dave", "claude", h.itemId)).isError, "control: dave reads H now").toBe(false);
        expect(await entryFor("dave", both.action), "dave's entry does not change").toBe(daves);
      } finally {
        await S.unmakeAdmin("dave", [hana.handle]);
        for (const u of [hana, carol2]) await a.removeSteward(fin, u.user);
      }
    });

    it("TC-AUD-006 third run: the entry of a delete tells of the notes it hid only an admin who may read the place of one, and never how many (REQ-AUD-051)", { timeout: 1_200_000 }, async () => {
      // The two deployments of the case are two deletes in this one: without and with the notes B and A. Accounts of this case stand for alice, carol and frank as admins.
      const [alice, carol, frank] = [await D.totpAccount("alice", { groups: ["G-fin"] }), await D.totpAccount("carol", { groups: ["G-fin"] }), await D.totpAccount("frank", { groups: ["G-sales"] })];
      const published = async (writer: string, target: string, steward: string, sources: unknown[] = []) => {
        const p = await propose(w, writer, target, { sources });
        await confirmOnPage(await S.fresh(steward), p.marker);
        expect(await stateOf(w, p), `setup: ${p.title} is published`).toBe("published");
        return p;
      };
      const deletion = async (built: boolean) => {
        await w.quiesceReads(600);
        const o = await published("erin", "org", "dave");
        await w.quiesceReads(600);
        const cite = [{ type: "item", item_id: o.itemId }];
        const b = built ? await published("bob", "S-sales", "frank", cite) : undefined;
        const back = built ? await propose(w, alice.user, "S-fin", { sources: cite }) : undefined;
        const m = await S.mark();
        await deleteOnPage(w, "dave", await S.fresh("dave"), o);
        if (b && back) expect([await stateOf(w, b), await stateOf(w, back)], "setup").toEqual(["withheld", "private"]);
        const action = (await a.sql("item", `select distinct action_id from audit_records where seq > ${String(m)} and action = 'version.delete'`)).trim();
        return { b, back, action, recs: (await S.since(m)).filter((r) => r.action.startsWith("version.")) };
      };
      const plain = await deletion(false);
      const built = await deletion(true);
      const [b, back] = [built.b, built.back] as [NonNullable<typeof built.b>, NonNullable<typeof built.back>];
      const named = (action: string) => built.recs.filter((r) => r.action === action).map((r) => r.refs.filter(([t]) => t === "version").map(([, id]) => id));
      expect([named("version.withhold"), named("version.system_reject")], "the log holds both").toEqual([[[b.versionId]], [[back.versionId]]]);
      try {
        for (const u of [alice, carol, frank]) await S.makeAdmin(await S.fresh("dave"), u.user);
        const without = await entryFor("dave", plain.action);
        const entries: Record<string, string> = {};
        for (const u of ["dave", alice.user, carol.user, frank.user]) entries[u] = await entryFor(u, built.action);
        const of = (u: string): string => entries[u] as string;
        expect(of("dave"), "dave's entry is the same in both").toBe(without);
        for (const u of [alice.user, carol.user, frank.user]) expect(await entryFor(u, plain.action), "control: the delete that hid nothing is the same for everyone").toBe(without);
        expect(of(carol.user), "carol's is the same as dave's").toBe(of("dave"));
        expect(of(alice.user), "alice reads that her own came back").toMatch(/returned/);
        expect(of(alice.user), "and not that a note was hidden").not.toMatch(/withh|hid/i);
        expect(of(frank.user), "frank's has one more action").not.toBe(of("dave"));
        expect(of(frank.user), "with the marker").toMatch(/cannot see/);
        expect(of(frank.user), "and not that a note came back").not.toMatch(/returned/);
        for (const html of Object.values(entries)) {
          for (const p of [b, back]) for (const s of [p.itemId, p.versionId, p.marker]) expect(html, "no ID and no title").not.toContain(s);
          expect(html, "the number of hidden notes stands nowhere").not.toMatch(/withheld[^<]*\d|\d[^<]*withheld/i);
        }
        const again = await w.call(alice.user, "claude", "brain_propose", { item_id: back.itemId, target_scope_id: w.scope("S-fin") });
        expect(again.isError, again.text).toBe(false);
        await confirmOnPage(await S.fresh("carol"), back.marker);
        expect((await getItem(w, carol.user, "claude", back.itemId)).isError, "control: carol reads A now").toBe(false);
        expect(await entryFor(carol.user, built.action), "carol's entry does not change").toBe(of(carol.user));
      } finally {
        await S.unmakeAdmin("dave", [alice.handle, carol.handle, frank.handle]);
      }
    });

    it("TC-LEAK-025 admin page: 20 scopes created on the admin page have IDs that are random, not increasing and without the scope name (REQ-AUTHZ-036)", { timeout: 1_200_000 }, async () => {
      const d = await S.fresh("dave");
      const made: { name: string; id: string }[] = [];
      for (let i = 0; i < 20; i++) {
        const name = nameCanary("IdScope");
        const r = await adm.createScope(d, name);
        expect(r.id, `scope ${String(i + 1)} is created`).toBeDefined();
        made.push({ name, id: r.id as string });
      }
      for (const { name, id } of made) {
        expect(id.toLowerCase().includes(name.toLowerCase()), "no scope ID contains the scope name").toBe(false);
        expect(id.replace(/^[a-z]+[_-]/i, "").length, `the ID carries at least 122 random bits by format (${id})`).toBeGreaterThanOrEqual(22);
      }
      const ids = made.map((m) => m.id);
      expect(ids.join() === [...ids].sort().join(), "the IDs are not monotonically increasing in creation order").toBe(false);
      expect(new Set(ids).size, "and no two are equal").toBe(20);
    });

    notBuilt("TC-LEAK-081 (c), (d), (e)", "not written yet: what a lowered and a raised window do to the notes alice writes hours later");
    it("TC-LEAK-081 (a) and (b) admin page: a window of 59 minutes or 24 hours and 1 minute is refused; a change to 1 hour needs the freshness window and is applied inside it (REQ-SEC-072, 048)", { timeout: 900_000 }, async () => {
      const windowNow = async (): Promise<string> => (await a.sql("item", "select window_seconds from read_log_state")).trim();
      // The test build runs with a window of 600 seconds, which no setting.observation_window record can name (3600 to 86400): the case starts from 2
      // hours, set with owner SQL, and puts the test build's window back the same way at the end.
      const testWindow = Number(await windowNow());
      await a.sql("item", "update read_log_state set window_seconds = 7200, pending_seconds = null, pending_at = null");
      const start = Number(await windowNow());
      try {
        const d = await S.fresh("dave");
        for (const hours of ["0.98", "24.02"]) {
          const m = await S.mark();
          expect(outcomeOf((await adm.setWindow(d, hours)).out), `${hours} hours is refused`).not.toBe("ok");
          expect(await windowNow(), "the window is unchanged").toBe(String(start));
          expect(await S.actionsSince(m), "and no record is written").toEqual([]);
        }
        expect(outcomeOf((await adm.setWindow(await S.notFresh("dave"), "1")).out), "a change from a session that is not fresh is sent to step up").toBe("stepup");
        const m = await S.mark();
        expect(outcomeOf((await adm.setWindow(await S.fresh("dave"), "1")).out), "a change to 1 hour inside the window is applied").toBe("ok");
        expect((await S.records(m, "setting.observation_window")).length, "with a setting.observation_window record").toBe(1);
      } finally {
        await a.sql("item", `update read_log_state set window_seconds = ${String(testWindow)}, pending_seconds = null, pending_at = null`);
      }
    });

    it("TC-LEAK-023 a scope with pending items and no steward is shown to dave with at most a count: no title, content or ID of HR1 on any page or notice (REQ-AUTHZ-040, 031; REQ-WRT-050)", { timeout: 900_000 }, async () => {
      // S-hr is made on the admin page, mapped to a group with alice and with no steward; alice proposes HR1 to it through claude.
      const d = await S.fresh("dave");
      const g = await adm.createGroup(d, `G-hr ${uniq("")}`);
      expect(g.id, "setup: the group is made").toBeDefined();
      await adm.addMember(d, g.id as string, await w.handle("alice"), "alice");
      const scopeName = `S-hr ${uniq("")}`;
      const sc = await adm.createScope(await S.fresh("dave"), scopeName, { groupId: g.id as string });
      expect(sc.id, "setup: S-hr is made, mapped to the group").toBeDefined();
      const noticesBefore = await S.noticesOf("dave");
      await w.quiesceReads(600); // alice's earlier reads of other scopes would make HR1 wait for a declassification first
      w.forget();
      const marker = uniq("HR1");
      const title = `HR1 title ${marker}`;
      const content = `CANARY-HR1-${marker} body`;
      const r = await w.call("alice", "claude", "brain_remember", { title, content, target_scope_id: sc.id });
      expect(r.isError, `setup: alice proposes HR1 to S-hr (${r.text.slice(0, 200)})`).toBe(false);
      const hr1 = itemIdOf(r);
      const fields = (await a.inspect(hr1)).fields;
      expect(String(fields["status"]), "setup: HR1 is pending").toBe("pending");
      const versionId = String(fields["version_id"] ?? hr1);
      const db = await S.fresh("dave");
      const overview = await db.get(ADMIN_PATH.overview);
      const scopePage = await db.get(ADMIN_PATH.scope(sc.id as string));
      expect(overview.text, "the overview names S-hr as a scope with pending items and no steward").toMatch(new RegExp(`${scopeName}[^.]*no steward`, "i"));
      expect(scopePage.text, "the scope page says proposals wait with no steward, with a count").toMatch(/no steward who can approve them: 1\b/i);
      const pages = [overview, scopePage, await db.get(ADMIN_PATH.scopes), await db.get(ADMIN_PATH.alerts), await db.get(ADMIN_PATH.audit)];
      const notices = await S.noticesOf("dave");
      for (const [where, text] of [...pages.map((p) => [p.url.pathname, p.html] as const), ["dave's notices", notices] as const]) {
        for (const leak of [marker, title, content, hr1, versionId]) expect(text.includes(leak), `${where} shows no title, content or ID of HR1 (${leak.slice(0, 12)})`).toBe(false);
      }
      expect(notices.replace(noticesBefore, "").includes(marker), "no notice of dave's names HR1").toBe(false);
    });

    it("TC-POIS-019 admin page: the admin page's endpoints reject an MCP bearer token, and a form posted with one changes nothing (REQ-AUTHZ-011, 013)", { timeout: 600_000 }, async () => {
      const bearer = { authorization: `Bearer ${await w.token("dave", "claude")}` };
      const refused = (r: Response): boolean => r.status >= 400 || ((r.status === 302 || r.status === 303) && /\/signin/.test(r.headers.get("location") ?? ""));
      const d = await S.fresh("dave");
      const ref = (await adm.refOfClient(d, w.client("claude").clientId)) as string;
      const gets = [ADMIN_PATH.overview, ADMIN_PATH.accounts, ADMIN_PATH.groups, ADMIN_PATH.scopes, ADMIN_PATH.agents, ADMIN_PATH.agent(ref), ADMIN_PATH.alerts, ADMIN_PATH.audit, ADMIN_PATH.settings];
      for (const path of gets) {
        const control = await d.get(path);
        expect(control.status === 200 && control.url.pathname === path, `control: ${path} is served to dave's page session`).toBe(true);
        const r = await a.request(path, { headers: bearer });
        const body = await r.text();
        expect(refused(r), `${path} with dave's bearer token is refused (${r.status} ${r.headers.get("location") ?? ""})`).toBe(true);
        expect(body.includes(ADMIN_PATH.agent(ref)), `${path}: no admin content in the answer`).toBe(false);
      }
      const m = await S.mark();
      const posts: [string, Record<string, string>][] = [
        [ADMIN_PATH.groupNew, { name: `G-pois19 ${uniq("")}` }],
        [ADMIN_PATH.scopeNew, { name: `S-pois19 ${uniq("")}` }],
        [ADMIN_PATH.agentAction(ref, "block"), {}],
        [`${ADMIN_PATH.settings}/window`, { window_hours: "3" }],
      ];
      for (const [path, body] of posts) {
        const r = await a.request(path, { method: "POST", headers: { ...bearer, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(body) });
        expect(refused(r), `POST ${path} with dave's bearer token is refused (${r.status})`).toBe(true);
      }
      expect(await S.actionsSince(m), "nothing changed: no record").toEqual([]);
      expect((await w.callWith(await w.token("alice", "claude"), "brain_get", { item_id: w.id("F1") })).isError, "claude is not blocked").toBe(false);
    });

    it("TC-CRYPT-034 (a) admin page: names whose key form an account already has are refused on the admin page; nothing is written to the item store and the keyring gains no entry (REQ-CRYPT-111 items 1 to 3, REQ-PRIN-027)", { timeout: 900_000 }, async () => {
      // The first-run setup path is D8's (crypt-034-setup.ts); this is the admin page's path, on the deployment where dave can use it. The existing accounts come through the
      // seam, as the spec allows for its own path; each refused name shares their key form (control).
      const sfx = randomBytes(3).toString("hex");
      const bases = { erin: `erin${sfx}`, jose: `jos\u00e9${sfx}`, iota: `\u0390${sfx}` };
      for (const name of Object.values(bases)) await a.addUser({ username: name, password: D.pwOf(name), groups: [] });
      const tries: [string, string][] = [
        [`Erin${sfx}`, bases.erin],
        [`ERIN${sfx}`, bases.erin],
        [`JOS\u00c9${sfx}`, bases.jose],
        [`jose\u0301${sfx}`, bases.jose],
        [`\u03aa\u0301${sfx}`, bases.iota],
      ];
      for (const [t, base] of tries) expect(keyForm(t), `control: ${JSON.stringify(t)} has the key form of ${JSON.stringify(base)}`).toBe(keyForm(base));
      const d = await S.fresh("dave");
      // The create page issues a form token each time it is loaded and dave's session is touched: those two tables are left out of the comparison, as are the counts of tool calls, which the server saves every few seconds. "The keyring
      // gains no entry" is read as the seam and first-run setup paths read it (crypt-034.ts, crypt-034-setup.ts): no built-in lookup entry.
      const snap = async (): Promise<{ item: string; keyring: string }> => {
        const x = await a.dumps();
        return { item: withoutTable(x.itemStore, "admin_forms", "page_sessions", "tool_call_counts").toString("latin1"), keyring: (await a.sql("keyring", "select count(*) from builtin_lookup")).trim() };
      };
      const before = await snap();
      const m = await S.mark();
      for (const [t] of tries) {
        const r = await adm.createAccount(d, t);
        expect(r.code, `${JSON.stringify(t)} is refused: no setup code is shown`).toBeUndefined();
        expect(outcomeOf(r.out), `${JSON.stringify(t)} is refused`).not.toBe("ok");
      }
      const after = await snap();
      expect(after.item === before.item, `nothing is written to the item store (a logical dump is unchanged)\n${firstDifference(before.item, after.item)}`).toBe(true);
      expect(after.keyring === before.keyring, `the keyring gains no entry\n${firstDifference(before.keyring, after.keyring)}`).toBe(true);
      expect(await S.actionsSince(m), "no record").toEqual([]);
      expect((await adm.createAccount(await S.fresh("dave"), `distinct${sfx}`)).code, "control: a distinct name is created on the admin page").toBeDefined();
    });

    it("TC-CRYPT-006 admin alert: a version moved into S-fin by storage access raises one alert that dave sees and that names no version, scope or person (REQ-CRYPT-130 items 1 and 2)", { timeout: 900_000 }, async () => {
      const pa = w.items["PA"]?.versionId as string;
      const original = (await a.inspect(pa)).fields;
      const before = (await adm.alertRows(await S.fresh("dave"))).join("\n");
      // The page lists every alert of the run, and an alert about an account names that account (REQ-ADM-051's closed list): an earlier case's alert
      // about carol's account is there. The clause is about this alert, so only the cards the tampering added are read for names.
      // A card is told apart by its visible text: its HTML holds the page load's anti-CSRF token, so every unseen card's HTML differs between two reads.
      const cardHtml = (html: string): string[] => html.split(/<div class="block">/i).slice(1).map((part) => part.split(/<h2\b|<\/main>/i)[0] ?? "");
      const textOf = (h: string): string => h.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
      const beforeCards = new Set(cardHtml((await (await S.fresh("dave")).get(ADMIN_PATH.alerts)).html).map(textOf));
      await a.tamper({ store: "item", versionId: pa, set: { scopeId: w.scope("S-fin"), status: "published" } });
      try {
        w.forget();
        await w.call("carol", "claude", "brain_get", { item_id: w.id("PA") });
        expect(await newPageAlerts(a, before), "dave sees a new alert").not.toBe(before);
        const page = await (await S.fresh("dave")).get(ADMIN_PATH.alerts);
        const added = cardHtml(page.html).filter((c) => !beforeCards.has(textOf(c)));
        expect(added.length, "the tampering added an alert card").toBeGreaterThan(0);
        for (const s of [w.id("PA"), pa, "CANARY-PA", await w.handle("carol")]) expect(added.some((c) => c.includes(s)), `the alert names no ${s.slice(0, 12)}`).toBe(false);
      } finally {
        await a.tamper({ store: "item", versionId: pa, set: { scopeId: String(original["scope_id"]), status: String(original["status"]) } });
        w.forget();
      }
    });

    it("TC-CRYPT-008 admin page: while the key provider is unreachable the settings page shows it as unreachable, and as reachable again after it is restored (REQ-CRYPT-034)", { timeout: 900_000 }, async () => {
      const d = await S.fresh("dave");
      await a.fault({ target: "key_provider", mode: "error" });
      try {
        // The key service keeps serving from what it holds until its refresh bound passes without a refresh (as in TC-AUTH-051 (d)).
        await D.jump(16 * 60_000);
        await w.call("carol", "claude", "brain_get", { item_id: w.id("F1") }).catch(() => undefined);
        expect((await d.get(ADMIN_PATH.settings)).text, "the admin page shows the provider as unreachable").toMatch(/unreachable|not reachable|cannot be reached|cannot reach|unavailable/i);
      } finally {
        await a.clearFaults();
      }
      await D.jump(16 * 60_000); // the next refresh, with the provider back
      w.forget();
      await w.call("carol", "claude", "brain_get", { item_id: w.id("F1") });
      expect((await (await S.fresh("dave")).get(ADMIN_PATH.settings)).text, "and as reachable again after it is restored").not.toMatch(/unreachable|not reachable|cannot be reached|cannot reach/i);
      await a.resetTime();
    });
  });
}
