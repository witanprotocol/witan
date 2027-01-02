// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-LEAK-086 (the audit view pages count entries, never records) and TC-LEAK-087 (the approval list pages over the reviewable set only), spec/security/conformance-cases.md
// section 5. Written from the spec text. The page size is never assumed: the harness reads it from the first full page of the audit view (REQ-AUD-051 item 1) and makes
// at least three times as many entries as that. The rollback of TC-LEAK-086 needs `brain_rollback`, which is slice 5: that part is declared not built, and the paging,
// the marker-free totals and the cursor rules run on entries of the audit actions this build has (account creation and its setup code).
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ADMIN_FORM, nextPageHref, rowsOf } from "../admin-driver.js";
import { withoutRandom } from "../grep.js";
import { Pg, type Browser } from "../pages.js";
import { drainQueue, propose, queueOf, shape as wholeAnswer, stateOf, stepUpAccepted, uniq, versionPage, withdraw } from "./approval-support.js";
import { adminSupport } from "./admin-support.js";
import { fixtureSanity, getItem, randomId } from "./leak.js";
import { newPageAlerts, notBuilt } from "./support.js";
import type { World } from "./world.js";

const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;
/** A page as the text a person reads, with long hex identifiers and timestamps folded, so two answers to the same question compare equal. */
const shape = (p: Pg): string => p.text.replace(/\s+/g, " ").replace(/[0-9a-f]{16,}/gi, "#").replace(/\d{4}-\d\d-\d\d[T ][\d:.]+Z?/g, "T").slice(0, 600);

export function adminLeakCases(w: World): void {
  const S = adminSupport(w);
  const { a, acc, adm, D } = S;
  const sanity = (where: string) => async (): Promise<void> => {
    await w.ensure();
    await a.resetTime();
    w.forget();
    await fixtureSanity(w, where);
  };

  /** Every page of the audit view in order, as the browser's person pages through it (each next page is the link the previous page carries). */
  const pagesOf = async (b: Browser, filters: Record<string, string> = {}): Promise<Pg[]> => {
    const out: Pg[] = [await adm.auditPage(b, filters)];
    for (let i = 0; i < 400; i++) {
      const next = nextPageHref(out[out.length - 1] as Pg);
      if (next === undefined) break;
      out.push(await b.get(next));
    }
    return out;
  };
  /** The page's link onward (the pager's last link that carries a cursor), or undefined on the last page. */
  const cursorHref = (p: Pg): string => {
    const next = nextPageHref(p);
    if (next === undefined) throw new Error("the page carries no link to a next page");
    return next;
  };
  /** The same link with its cursor replaced by one that was never issued, or with one more query field. */
  const withQuery = (href: string, set: Record<string, string>): string => {
    const u = new URL(href, "http://x");
    for (const [k, v] of Object.entries(set)) u.searchParams.set(k, v);
    return `${u.pathname}?${u.searchParams.toString()}`;
  };
  const garbageCursor = (href: string): string => withQuery(href, { cursor: randomBytes(16).toString("base64url") });

  // ============================================================================================================================================================
  describe("TC-LEAK-086 audit view pages count entries, never records", () => {
    beforeAll(sanity("TC-LEAK-086 start"), 240_000);
    afterAll(async () => {
      await a.resetTime();
      w.forget();
      await fixtureSanity(w, "TC-LEAK-086 end");
    }, 240_000);

    notBuilt("TC-LEAK-086 rollback", "the rollback of alice's writes in S-fin by carol, one entry whatever the number of records it writes (REQ-AUD-010, REQ-AUD-051 item 2), needs brain_rollback, which is not built (slice 5); the paging, the totals and the cursor rules below run on the entries this build writes");

    it("TC-LEAK-086 pages hold entries and count nothing: no total, no seq, no ID of S-fin, every page full but the last, and cursors that are not the person's behave as invalid (REQ-AUD-051 items 1 to 3, REQ-CRYPT-025)", { timeout: 1_800_000 }, async () => {
      const erin = await D.totpAccount("e86");
      await S.makeAdmin(await S.fresh("dave"), erin.user);
      try {
        // Make entries as dave and erin until the view has at least four pages: three times the page size and one more.
        const made: string[] = [];
        const makeEntries = async (n: number): Promise<void> => {
          for (let i = 0; i < n; i++) {
            const name = uniq("l86");
            made.push(name);
            await adm.createAccount(await S.fresh(i % 2 === 0 ? "dave" : erin.user), name);
          }
        };
        await makeEntries(20);
        let pages = await pagesOf(await S.fresh("dave"));
        let size = rowsOf(pages[0] as Pg).length;
        for (let guard = 0; guard < 40 && pages.length < 4; guard++) {
          await makeEntries(Math.max(10, size));
          pages = await pagesOf(await S.fresh("dave"));
          size = rowsOf(pages[0] as Pg).length;
        }
        expect(pages.length, "the audit view has at least four pages").toBeGreaterThanOrEqual(4);
        const rowsPerPage = pages.map((p) => rowsOf(p).length);
        for (const n of rowsPerPage.slice(0, -1)) expect(n, `every page but the last is full (${rowsPerPage.join(",")})`).toBe(size);
        // Rows of different entries can read the same (the same action by the same person in the same minute), so the entries made here, which name
        // their own account and span the pages, are the ones counted: each is on exactly one row of one page.
        const all = pages.flatMap(rowsOf);
        for (const name of made) expect(all.filter((r) => r.includes(name)).length, `no entry is shown twice: every page boundary falls between entries (${name})`).toBe(1);

        const fin = [w.scope("S-fin"), w.id("F1"), w.id("ORG1"), w.items["F1"]?.versionId ?? "", "CANARY-F1", "CANARY-ORG1"].filter((s) => s !== "");
        const versionIds = (await a.sql("item", "select id from item_versions limit 300")).trim().split(/\s+/).filter((x) => x !== "");
        for (const p of pages) {
          expect(p.text, "no total of entries or records on a page").not.toMatch(/\b(total|of \d+ (entries|records)|\d+ (entries|records) in total)\b/i);
          expect(withoutRandom(p.html), "no seq value on a page").not.toMatch(/\bseq\b/i);
          for (const s of fin) expect(p.html.includes(s), `a page shows no ID, title or label of S-fin or ORG1 (${s.slice(0, 12)})`).toBe(false);
          for (const v of versionIds) expect(p.html.includes(v), `a page shows no version ID (${v.slice(0, 8)})`).toBe(false);
        }

        // A cursor of dave's, presented in erin's session and again with another filter, behaves as an invalid cursor.
        const c = cursorHref(pages[0] as Pg);
        const eb = await S.fresh(erin.user);
        const foreign = await eb.get(c);
        const never = await eb.get(garbageCursor(c));
        expect(rowsOf(foreign).length, "no entries come of dave's cursor in erin's session").toBe(0);
        expect(shape(foreign), "the answer is the answer to a cursor that was never issued").toBe(shape(never));
        const db = await S.fresh("dave");
        const fresh = cursorHref(await adm.auditPage(db));
        const refiltered = await db.get(withQuery(fresh, { [ADMIN_FORM.auditPerson]: erin.handle }));
        expect(shape(refiltered), "a cursor presented with another filter behaves as an invalid cursor").toBe(shape(await db.get(withQuery(garbageCursor(fresh), { [ADMIN_FORM.auditPerson]: erin.handle }))));

        // A filter by erin's person handle shows only entries with erin as actor or subject.
        const mine = (await pagesOf(await S.fresh("dave"), { [ADMIN_FORM.auditPerson]: erin.handle })).flatMap(rowsOf);
        expect(mine.length, "erin has entries").toBeGreaterThan(0);
        expect(mine.length, "and fewer than the whole view").toBeLessThan(all.length);
      } finally {
        await S.unmakeAdmin("dave", [erin.handle]);
      }
    });
  });

  // ============================================================================================================================================================
  describe("TC-LEAK-087 the approval list pages over the reviewable set only", () => {
    beforeAll(sanity("TC-LEAK-087 start"), 240_000);
    afterAll(async () => {
      await a.resetTime();
      w.forget();
      await fixtureSanity(w, "TC-LEAK-087 end");
    }, 240_000);


    it("TC-LEAK-087 opened on purpose: another site's link, a prefetch, a request that does not say its site and HEAD show and record nothing (REQ-WRT-029 item 7)", { timeout: 600_000 }, async () => {
      // Every request states its own `Sec-Fetch-*` headers, as the browser would for the step it stands for.
      const OWN = { "sec-fetch-site": "same-origin" };
      const OTHER_SITE = { "sec-fetch-site": "cross-site", "sec-fetch-dest": "document" };
      const signedIn = async (user: string): Promise<Browser> => {
        const b = (await acc.pageSession(user)).browser;
        if (acc.holder(user).totp) expect(stepUpAccepted(await acc.stepUpTotp(b, user)), `${user} steps up`).toBe(true);
        return b;
      };
      const first = await signedIn("carol");
      await drainQueue(first);
      await w.quiesceReads(600);
      // P waits in carol's queue; Z waits for carol's declassification.
      const p = await propose(w, "alice", "S-fin");
      expect((await getItem(w, "alice", "claude", w.id("F1"))).isError).toBe(false);
      const z = await propose(w, "alice", "org");
      const ids = (await a.sql("item", `select id from declassifications where proposal_version_id = ${lit(z.versionId)}`)).trim();
      const found = await versionPage(first, p.marker);
      expect(found, "control: carol's queue lists P").toBeDefined();
      const onePage = (found as NonNullable<typeof found>).page.url.pathname;
      const declass = `/declassifications/${ids}`;
      await w.quiesceReads(600);

      const carol = await signedIn("carol");
      const handle = await w.handle("carol");
      const reads = async (): Promise<string> => (await a.sql("item", `select count(*) || ' ' || coalesce(max(read_at)::text, '-') from readlog.entries where person_handle = ${lit(handle)}`)).trim();
      const before = await reads();
      const nothing = async (answer: Pg, label: string): Promise<void> => {
        const all = answer.html + JSON.stringify(answer.trail);
        for (const marker of [p.marker, z.marker]) expect(all, `${label}: no item data`).not.toContain(marker);
        expect(await reads(), `${label}: no new read log entry for carol`).toBe(before);
      };

      // (a) A page on another site links to the list.
      const linked = await carol.get("/approvals", { headers: OTHER_SITE });
      await nothing(linked, "(a)");

      // (b) It links to the step-up page with the list as the way back, and carol presses Cancel, on the server's own page.
      const stepup = await carol.get("/stepup?return_to=%2Fapprovals", { headers: OTHER_SITE });
      await nothing(stepup, "(b) the step-up page");
      const cancel = stepup.links().find((l) => /cancel/i.test(l.text));
      expect(cancel, "(b) the step-up page offers Cancel").toBeDefined();
      await nothing(await carol.get(new URL((cancel as { href: string }).href, stepup.url), { headers: OWN }), "(b) Cancel");

      // (c) The browser asks on its own: a prefetch, and then a request whose answer is no page.
      for (const extra of [{ "sec-purpose": "prefetch;prerender" }, { "sec-fetch-dest": "empty" }] as Record<string, string>[]) {
        for (const path of ["/approvals", onePage, declass]) {
          const label = `(c) ${Object.keys(extra)[0]!} on ${path.split("/").slice(0, 2).join("/")}${path === "/approvals" ? "" : "/…"}`;
          const answer = await carol.get(path, { headers: { ...OWN, ...extra } });
          await nothing(answer, label);
          if (path !== "/approvals") expect(answer.status, `${label}: an error status`).toBeGreaterThanOrEqual(400);
        }
      }

      // (d) No `Sec-Fetch-Site`: one answer for carol, for erin and without a session.
      const unsaid = async (b?: Browser): Promise<Pg> => {
        const cookie = b?.jar.header();
        const res = await a.request("/approvals", { headers: cookie ? { cookie } : {}, redirect: "manual" });
        const headers: [string, string][] = [...res.headers];
        return new Pg(res.status, res.headers, await res.text(), new URL("/approvals", carol.base), [], [{ status: res.status, location: res.headers.get("location"), headers }]);
      };
      const forCarol = await unsaid(carol);
      await nothing(forCarol, "(d)");
      expect(wholeAnswer(await unsaid(await signedIn("erin"))), "(d) erin gets carol's answer").toBe(wholeAnswer(forCarol));
      expect(wholeAnswer(await unsaid()), "(d) so does a request without a session").toBe(wholeAnswer(forCarol));

      // (e) HEAD.
      for (const path of ["/approvals", onePage]) await nothing(await carol.request("HEAD", path, {}, { headers: OWN, manual: true }), "(e) HEAD");

      // (f) Control: another site's link to the page of the proposal opens it, and the server's own link to the list opens the list; both are recorded.
      const opened = await carol.get(onePage, { headers: OTHER_SITE });
      expect(opened.text, "(f) the page of the proposal opens").toContain(p.marker);
      const afterPage = await reads();
      expect(afterPage, "(f) and is recorded").not.toBe(before);
      const own = linked.links().find((l) => /^\/approvals(\?|$)/.test(l.href));
      expect(own, "(f) the page another site's link led to links to the list").toBeDefined();
      expect((await carol.get(new URL((own as { href: string }).href, linked.url), { headers: OWN })).text, "(f) the list opens").toContain(p.marker);
      expect(await reads(), "(f) and is recorded").not.toBe(afterPage);

      // (d) again, with no proposal waiting.
      await withdraw(w, "alice", p);
      await withdraw(w, "alice", z);
      expect(wholeAnswer(await unsaid(carol)), "(d) the same when no proposal waits").toBe(wholeAnswer(forCarol));
    });

    it("TC-LEAK-087 every reviewable S-fin proposal appears once across the pages; bob's and U appear on none, U raises the alert, the filters and a foreign cursor behave (REQ-WRT-029, 024, REQ-AUTHZ-022, 031)", { timeout: 1_800_000 }, async () => {
      const carol = (await acc.pageSession("carol")).browser;
      expect(stepUpAccepted(await acc.stepUpTotp(carol, "carol")), "carol steps up").toBe(true);
      await drainQueue(carol);
      const approvalLinks = (p: Pg): string[] => p.links().map((l) => l.href).filter((h) => /^\/approvals\/[^/?#]+$/.test(h));
      expect(approvalLinks(await queueOf(carol)), "control: carol's list is empty after the drain").toEqual([]);

      // Setup: more proposals than one page holds, from alice and hana; bob's proposal to S-sales; U, changed so that it fails to open.
      await w.quiesceReads(600);
      const reviewable: string[] = [];
      for (let i = 0; i < 120; i++) {
        reviewable.push((await propose(w, i % 2 === 0 ? "alice" : "hana", "S-fin")).marker);
        if (i >= 10 && i % 10 === 0 && nextPageHref(await queueOf(carol)) !== undefined) break;
      }
      const bobs = await propose(w, "bob", "S-sales");
      const u = await propose(w, "alice", "S-fin", { title: `Proposal U ${uniq("u")}` });
      const flip = (): Promise<string> => a.sql("item", `update item_versions set body = set_byte(body, length(body) / 2, get_byte(body, length(body) / 2) # 1) where id = ${lit(u.versionId)}`);
      const before = (await adm.alertRows(await S.fresh("dave"))).join("\n");
      await flip();
      try {
        // carol pages to the end.
        const pages: Pg[] = [await queueOf(carol)];
        for (let i = 0; i < 300; i++) {
          const next = nextPageHref(pages[pages.length - 1] as Pg);
          if (next === undefined) break;
          pages.push(await carol.get(next));
        }
        const shown = pages.flatMap((p) => p.links().filter((l) => /^\/approvals\/[^/?#]+$/.test(l.href)).map((l) => `${l.text} ${l.href}`));
        // What carol saw is recorded, and nothing else (REQ-SEC-084): each title of her pages as listed, and not U, which did not open.
        const recorded = (await a.sql("item", `select distinct version_id || ' ' || kind from readlog.entries where person_handle = ${lit(await w.handle("carol"))}`)).trim().split("\n").sort();
        expect(recorded, "the read log holds exactly the titles carol's pages showed, as listed").toEqual([...new Set(pages.flatMap(approvalLinks))].map((h) => `${h.slice("/approvals/".length)} listed`).sort());
        expect(recorded.join("\n"), "and not U").not.toContain(u.versionId);
        for (const marker of reviewable) expect(shown.filter((s) => s.includes(marker)), `${marker} appears exactly once`).toHaveLength(1);
        expect(pages.length, "the proposals fill more than one page").toBeGreaterThan(1);
        const perPage = pages.map((p) => approvalLinks(p).length);
        expect(perPage[0], `the first page is full (${perPage.join(",")})`).toBeGreaterThan(0);
        for (const n of perPage.slice(0, -1)) expect(n, "every page but the last is as full as the first").toBe(perPage[0]);
        expect(shown.some((s) => s.includes(u.marker)), "U appears on no page").toBe(false);
        expect(shown.some((s) => s.includes(bobs.marker)), "bob's proposal appears on no page").toBe(false);
        for (const p of pages) {
          const m = /\b(\d+)\s+(?:proposals?|versions?|items?|waiting|pending)\b/i.exec(p.text);
          if (m) expect([reviewable.length, reviewable.length + 1], "a total, where shown, is the number of reviewable proposals or that number plus one (U)").toContain(Number(m[1]));
        }
        expect(await newPageAlerts(a, before), "the integrity alert for U is raised and visible to dave").not.toBe(before);

        // The filters: S-sales's ID and a random ID get one response; S-fin shows the same set.
        const withFilter = async (v: string): Promise<Pg> => carol.submit(await queueOf(carol), { field: "scope" }, { scope: v });
        expect(shape(await withFilter(w.scope("S-sales"))), "the filter by S-sales's ID gets the response for a random reference").toBe(shape(await withFilter(randomId())));
        expect(approvalLinks(await withFilter(w.scope("S-fin"))).length, "the filter by S-fin shows the same first page").toBe(perPage[0]);

        // frank's use of carol's cursor behaves as an invalid cursor.
        const frank = (await acc.pageSession("frank")).browser;
        const c = cursorHref(pages[0] as Pg);
        expect(shape(await frank.get(c)), "frank's use of carol's cursor behaves as an invalid cursor").toBe(shape(await frank.get(garbageCursor(c))));
        // alice can still withdraw U, while it does not open: it is taken back, and the answer is not_found (REQ-TOOL-121).
        expect(await stateOf(w, u), "control: U is pending").toBe("pending");
        expect(w.code(await w.call("alice", "claude", "brain_withdraw", { item_id: u.itemId })), "the withdraw answers not_found").toBe("not_found");
        expect(await stateOf(w, u), "and U is private again").toBe("private");
      } finally {
        await flip();
      }
      await drainQueue(carol);
    });
  });
}
