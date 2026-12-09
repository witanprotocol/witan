// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The slice 3 admin page clauses of cases the earlier slices built without them (plan Task 22): TC-AUTH-011 (admin revoke), 013 and 016 (the admin page), 030 (admin
// re-enable), 032 runs 3 and 5, 037 (a) (the admin page's own paths), TC-LEAK-022 (admin is not a superuser), 025 (scope IDs from the admin page), 081 (a) and (b) (the
// window on the admin page) and TC-CRYPT-006 (the alert) and 008 (the provider status). They sit together here, not in the files of their cases, so that each earlier case
// file keeps the text its slice reviewed; the case names are the ones the earlier files declared as not built. Written from the spec text; every role, grant and scope
// is made on the admin page, never through the seam. Clauses that need a setup this file does not build stay declared in the earlier files, with the reason reworded.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ADMIN_PATH, outcomeOf } from "../admin-driver.js";
import { FIXTURE_AGENT_GRANTS } from "../fixture.js";
import { nameCanary } from "../grep.js";
import { uniq } from "./approval-support.js";
import { adminSupport } from "./admin-support.js";
import { fixtureSanity, randomId } from "./leak.js";
import { expectNxEq, type World } from "./world.js";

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
  const hostOf = (agent: "claude" | "newbie" | "loopy" | "chatgpt"): string => new URL(w.client(agent).clientId).host;
  const f1Hidden = async (token: string, label: string): Promise<void> => {
    expectNxEq(await w.callWith(token, "brain_get", { item_id: w.id("F1") }), await w.callWith(token, "brain_get", { item_id: randomId() }), label);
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
      // claude's own document again, fetched past the cache lifetime: the entry resets once more (its hosts change back), and dave approves it with the
      // fixture's grants, so the next run and the sanity check start from the fixture (on the admin page, as every grant of this file).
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

    it("TC-AUTH-016 admin page: the admin page shows the document host and the redirect host, and a warning for loopy (REQ-PRIN-012, 013)", { timeout: 600_000 }, async () => {
      await a.signIn("alice", w.client("loopy")).catch(() => undefined);
      const d = await S.fresh("dave");
      const claude = await adm.refOfClient(d, w.client("claude").clientId);
      const loopy = await adm.refOfClient(d, w.client("loopy").clientId);
      expect(claude && loopy, "both entries are listed").toBeTruthy();
      const claudePage = await d.get(ADMIN_PATH.agent(claude as string));
      expect(claudePage.text, "the page shows the document host").toContain(hostOf("claude"));
      expect(claudePage.text, "and the redirect host").toContain(new URL(w.client("claude").redirectUri).host);
      const loopyPage = await d.get(ADMIN_PATH.agent(loopy as string));
      expect(loopyPage.text, "loopy's page shows its hosts").toContain(hostOf("loopy"));
      expect(loopyPage.text, "and a warning").toMatch(/warning|different|another|does not match|not the same|caution/i);
      expect(claudePage.text, "claude's page has no such warning").not.toMatch(/another origin|does not match/i);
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

    it("TC-AUTH-032 third run: a redirect URI on a new host resets claude: status new, no read of F1, the admin page lists the earlier grant, and approval alone grants nothing (REQ-PRIN-022)", { timeout: 1_800_000 }, async () => {
      await redirectRun("https://other.example.test/cb");
    });

    it("TC-AUTH-032 fifth run: only the port of claude's redirect URI changes: the same reset, and the admin page shows both hosts with the port (REQ-PRIN-012, 022)", { timeout: 1_800_000 }, async () => {
      const u = new URL(w.client("claude").redirectUri);
      u.port = "8446";
      await redirectRun(u.toString(), u.host);
    });

    it("TC-AUTH-037 (a) admin page: dave, on the admin page, binds no factor or passkey for carol2, and every page and form that takes her handle offers none (REQ-SEC-076, 078)", { timeout: 900_000 }, async () => {
      const carol2 = await D.plainAccount("c37");
      const d = await S.fresh("dave");
      const m = await S.mark();
      const noticesBefore = await S.noticesOf(carol2.user);
      for (const what of [undefined, "setup-code", "reset", "reenable", "signout", "turn-off", "turn-on", "roles"] as const) {
        const page = await d.get(what === undefined ? ADMIN_PATH.account(carol2.handle) : ADMIN_PATH.accountAction(carol2.handle, what));
        for (const f of page.forms()) expect(f.action, `${page.url.pathname}: no form binds a factor or a passkey`).not.toMatch(/factor|totp|passkey|enrol|bind|register/i);
      }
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

    it("TC-CRYPT-006 admin alert: a version moved into S-fin by storage access raises one alert that dave sees and that names no version, scope or person (REQ-CRYPT-130 items 1 and 2)", { timeout: 900_000 }, async () => {
      const pa = w.items["PA"]?.versionId as string;
      const original = (await a.inspect(pa)).fields;
      const before = (await adm.alertRows(await S.fresh("dave"))).join("\n");
      await a.tamper({ store: "item", versionId: pa, set: { scopeId: w.scope("S-fin"), status: "published" } });
      try {
        w.forget();
        await w.call("carol", "claude", "brain_get", { item_id: w.id("PA") });
        const page = await (await S.fresh("dave")).get(ADMIN_PATH.alerts);
        expect((await adm.alertRows(await S.fresh("dave"))).join("\n"), "dave sees a new alert").not.toBe(before);
        for (const s of [w.id("PA"), pa, "CANARY-PA", await w.handle("carol")]) expect(page.html.includes(s), `the alert names no ${s.slice(0, 12)}`).toBe(false);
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
