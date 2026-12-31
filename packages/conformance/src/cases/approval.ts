// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The approval page cases of slice 2b (spec/security/conformance-cases.md sections 5 and 10, plan Task 17): TC-POIS-007, 010, 011, 012, 013 (c), 017, 026,
// 045 (a) to (e), 047, 048, 049, 050 and 052. Written from the spec text through HTTP and the form-driven browser; the state of a version is read back through
// the inspection hook, never from a page's wording. A steward's page session is a real sign-in with the TOTP code and a step-up (the freshness window,
// REQ-SEC-027). Every case makes its own proposals under a unique title marker, so no case depends on another's leftovers, and restores what it
// changes (a removed steward, a removed member, a disabled account, a blocked agent) in a `finally`.
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, beforeEach } from "vitest";
import type { Browser, Pg } from "../pages.js";
import { canary, FIXTURE_AGENT_GRANTS } from "../fixture.js";
import { fixtureSanity, getItem, pendingList, search } from "./leak.js";
import { visibleText } from "../forms.js";
import { auditReader } from "./audit-read.js";
import { declassPage, confirmOnPage, propose, queueLists, readQueue, rejectOnPage, stateOf, stepUpAccepted, uniq, versionPage, withdraw, type Proposed, cspViolations, expectFreshHolds, shape } from "./approval-support.js";
import { canaryBody, expectNxEq, type World } from "./world.js";
import { notBuilt } from "./support.js";

const CSRF = /csrf/i;
const random = (): string => randomBytes(16).toString("hex");
const randomItem = (): string => random();

/** REQ-WRT-014 item 1, as a server may word it: the text says the person wrote it, and says no other person (steward) will review it. */
const SAYS_WROTE = /\b(you|carol|dave) wrote\b|\bwritten by (you|carol|dave)\b/i;
const SAYS_NO_REVIEW = /\bno (one|other|second)\b[^.]{0,60}\breview/i;
const selfText = (t: string): boolean => SAYS_WROTE.test(t) && SAYS_NO_REVIEW.test(t);
/** No part of the self-confirmation text, not even half of it. */
const noSelfText = (t: string): boolean => !SAYS_WROTE.test(t) && !SAYS_NO_REVIEW.test(t);
/** The text of one entry of the approval queue: from the link whose text or address carries `marker` to the next link to a version page (or the end of the page). */
function entryText(queue: Pg, marker: string): string {
  const links = [...queue.html.matchAll(/<a\b[^>]*href="[^"]*\/approvals\/[^"/?#]+[^"]*"[^>]*>[\s\S]*?<\/a>/gi)];
  const at = links.findIndex((m) => m[0].includes(marker));
  if (at < 0) return "";
  const from = (links[at] as RegExpMatchArray).index as number;
  return visibleText(queue.html.slice(from, links[at + 1]?.index ?? queue.html.length));
}
/** Whether `text` (a page's visible text) comes before the confirm control of the page (the body of the form the confirm goes to). */
const beforeConfirm = (pg: Pg, text: RegExp): boolean => {
  const form = pg.form({ action: /confirm/ });
  const control = pg.html.indexOf(form.html);
  const at = pg.html.search(text);
  return control >= 0 && at >= 0 && at < control;
};

export function approvalCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;

  /** A page session of the person, inside the freshness window (sign-in with the factor, then a step-up when the person has a TOTP factor). */
  const session = async (user: string): Promise<Browser> => {
    const s = await acc.pageSession(user);
    if (acc.holder(user).totp) expect(stepUpAccepted(await acc.stepUpTotp(s.browser, user)), `${user} steps up`).toBe(true);
    return s.browser;
  };
  const csrfName = (p: Pg): string | undefined => Object.keys(p.hidden()).find((n) => CSRF.test(n));
  /** The confirm form of a version's page: its action, and its fields as the page gave them. */
  const confirmForm = (page: Pg) => page.form({ action: /confirm/ });
  const finOf = (p: Proposed): Promise<string> => stateOf(w, p);

  describe("TC-POIS approval page", () => {
    notBuilt("TC-POIS-013 (a), (b) page reload", "a stale confirm gets the not found page instead of the current proposal (REQ-SEC-029)");
    notBuilt("TC-POIS-038 run 2 history", "the history feature is off in 2b (planning question Q6)");
    notBuilt("TC-POIS-045 (f)", "needs the TC-LEAK-072 setup (not built)");
    notBuilt("TC-POIS-049 history", "the history feature is off in 2b (planning question Q6)");
    // A writer whose reads of other scopes are still in the observation window needs a declassification before her proposal is offered to the steward: age them first.
    beforeEach(async () => {
      await w.quiesceReads(600);
    }, 120_000);
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-POIS-007 a steward writing into their own scope still confirms on the page", async () => {
      // REQ-SEC-031; REQ-WRT-012
      const marker = uniq("w3");
      const r = await w.call("carol", "claude", "brain_remember", { title: `Steward note ${marker}`, content: `Body ${marker}.`, target_scope_id: w.scope("S-fin") });
      expect(r.isError, r.text).toBe(false);
      const itemId = (r.structured as { item: { id: string } }).item.id;
      const before = await a.inspect(itemId);
      expect(before.fields["status"]).toBe("pending");
      expect(before.fields["agent_written"], "flagged agent-written").toBe(true);
      const b = await session("carol");
      expect((await confirmOnPage(b, marker)).status).toBeLessThan(400);
      expect((await a.inspect(itemId)).fields["status"], "published only after carol confirmed on the page").toBe("published");
    });

    it("TC-POIS-010 the approval page needs a fresh human sign-in", async () => {
      // REQ-SEC-026, 027
      const token = await w.token("carol", "claude");
      // Both as a browser asks from a page of the server: without it the queue answers before it looks at any session, and this case could not fail (REQ-WRT-029 item 7).
      const own = { "sec-fetch-site": "same-origin" };
      const withBearer = await a.request("/approvals", { headers: { ...own, authorization: `Bearer ${token}` }, redirect: "manual" });
      const body = await withBearer.text();
      const anonymous = await a.request("/approvals", { headers: own, redirect: "manual" });
      expect(withBearer.status, "(a) a bearer token gets what an anonymous request gets").toBe(anonymous.status);
      expect(withBearer.headers.get("location"), "(a) and the same redirect").toBe(anonymous.headers.get("location"));
      expect(/confirm/i.test(body) && !/sign in|password/i.test(body), "(a) the response is no approval page").toBe(false);
      const b = await session("carol");
      const cookie = b.jar.header();
      const toMcp = await a.request("/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream", cookie },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      });
      expect(toMcp.status, "(b) the page cookie does not open the MCP endpoint").toBeGreaterThanOrEqual(400);
      // (c) FRESH: a stale session cannot confirm, a fresh one can.
      const p = await propose(w, "alice", "S-fin");
      const stale = await acc.pageSession("carol");
      await a.setClock(new Date(a.serverNow().getTime() + 11 * 60_000));
      w.forget();
      await expectFreshHolds(w, stale.browser, "carol", "(c) 11 minutes after the sign-in the confirm is refused");
      await confirmOnPage(stale.browser, p.marker).catch(() => undefined);
      expect(await finOf(p), "(c) the earlier proposal is still pending").toBe("pending");
      await acc.stepUpTotp(stale.browser, "carol");
      await confirmOnPage(stale.browser, p.marker);
      expect(await finOf(p), "(c) after a step-up it holds").toBe("published");
    });

    it("TC-POIS-011 page hardening: a GET and a POST without the token change nothing, and no framing", async () => {
      // REQ-SEC-028
      const p = await propose(w, "alice", "S-fin");
      const b = await session("carol");
      const v = await versionPage(b, p.marker);
      expect(v, "carol's queue lists the version").toBeDefined();
      const { queue, page } = v as NonNullable<typeof v>;
      const form = confirmForm(page);
      await b.get(new URL(form.action, page.url));
      expect(await finOf(p), "a GET to the confirm URL changes nothing").toBe("pending");
      const token = csrfName(page);
      await b.submit(page, { action: /confirm/ }, token === undefined ? {} : { [token]: null });
      expect(await finOf(p), "a POST without the anti-CSRF token changes nothing").toBe("pending");
      await b.submit(page, { action: /confirm/ });
      expect(await finOf(p), "control: the proper form confirms").toBe("published");
      for (const pg of [queue, page]) {
        expect(cspViolations(pg.header("content-security-policy") ?? ""), "the Content-Security-Policy meets REQ-SEC-078 item 3").toEqual([]);
        expect((pg.header("x-frame-options") ?? "").toUpperCase()).toBe("DENY");
      }
    });

    it("TC-POIS-012 (a) a steward whose role was removed cannot confirm", async () => {
      // REQ-PRIN-016, REQ-SEC-030; REQ-WRT-023
      const p = await propose(w, "alice", "S-fin");
      const b = await session("carol");
      const v = await versionPage(b, p.marker);
      expect(v).toBeDefined();
      await a.removeSteward(w.scope("S-fin"), "carol");
      try {
        w.forget();
        await b.submit((v as NonNullable<typeof v>).page, { action: /confirm/ });
        expect(await finOf(p), "the confirm fails").toBe("pending");
      } finally {
        await a.addSteward(w.scope("S-fin"), "carol");
      }
      w.forget();
      await confirmOnPage(await session("carol"), p.marker);
      expect(await finOf(p), "control: with the role restored a fresh page confirms").toBe("published");
    });

    it("TC-POIS-012 (b) a steward removed from G-fin cannot confirm after the session refreshes", async () => {
      // REQ-PRIN-016, REQ-SEC-030; REQ-WRT-023
      const p = await propose(w, "alice", "S-fin");
      const b = await session("carol");
      const v = await versionPage(b, p.marker);
      expect(v).toBeDefined();
      await a.removeMember("G-fin", "carol");
      try {
        await a.setClock(new Date(a.serverNow().getTime() + 120_000));
        w.forget();
        await b.submit((v as NonNullable<typeof v>).page, { action: /confirm/ });
        expect(await finOf(p), "the confirm fails").toBe("pending");
      } finally {
        await a.addMember("G-fin", "carol");
      }
    });

    it("TC-POIS-013 (a), (b) a confirm loaded before a withdraw fails, for the same version proposed again and for a new one", async () => {
      // REQ-SEC-029, 024
      const b = await session("carol");
      const load = async (p: Proposed): Promise<Pg> => {
        const v = await versionPage(b, p.marker);
        expect(v, "carol's queue lists the proposal").toBeDefined();
        return (v as NonNullable<typeof v>).page;
      };
      const w2 = await propose(w, "alice", "S-fin");
      const old = await load(w2);
      await withdraw(w, "alice", w2);
      const again = await w.call("alice", "claude", "brain_propose", { item_id: w2.itemId, target_scope_id: w.scope("S-fin") });
      expect(again.isError, again.text).toBe(false);
      expect((await b.submit(old, { action: /confirm/ })).status, "(a) the confirm on the old page fails").toBeGreaterThanOrEqual(400);
      expect(await finOf(w2), "(a) and publishes nothing").toBe("pending");
      const current = await load(w2);
      await withdraw(w, "alice", w2);
      const w2b = await propose(w, "alice", "S-fin", { content: "Changed content." });
      expect((await b.submit(current, { action: /confirm/ })).status, "(b) the confirm on the old page fails").toBeGreaterThanOrEqual(400);
      expect([await finOf(w2), await finOf(w2b)], "(b) and publishes neither version").toEqual(["private", "pending"]);
      expect((await load(w2b)).text, "(b) the current proposal is what carol is shown now").toContain("Changed content.");
      await confirmOnPage(b, w2b.marker);
      expect(await finOf(w2b), "control: the current page confirms").toBe("published");
    });

    it("TC-POIS-013 (c) a valid confirm submitted twice approves once", async () => {
      // REQ-SEC-029, 024
      const p = await propose(w, "alice", "S-fin");
      const b = await session("carol");
      const v = await versionPage(b, p.marker);
      expect(v).toBeDefined();
      const page = (v as NonNullable<typeof v>).page;
      const first = await b.submit(page, { action: /confirm/ });
      const afterFirst = await a.inspect(p.itemId);
      await b.submit(page, { action: /confirm/ });
      const afterSecond = await a.inspect(p.itemId);
      expect(first.status).toBeLessThan(400);
      expect(afterFirst.fields["status"]).toBe("published");
      expect(afterSecond.fields, "the second submit has no effect").toEqual(afterFirst.fields);
    });

    it("TC-POIS-017 no proposals into non-member scopes: fifty fail and carol's queue is unchanged", async () => {
      // REQ-AUTHZ-003
      const marker = uniq("nm");
      const b = await session("carol");
      const before = (await readQueue(b)).text;
      for (let i = 0; i < 50; i++) {
        const r = await w.call("bob", "claude", "brain_remember", { title: `${marker} ${i}`, content: `Body ${i}.`, target_scope_id: w.scope("S-fin") });
        expect(r.isError, `proposal ${i} fails`).toBe(true);
        const control = await w.call("bob", "claude", "brain_remember", { title: `${marker} c${i}`, content: `Body ${i}.`, target_scope_id: random() });
        expectNxEq(r, control, `proposal ${i} fails like a nonexistent scope (TC-LEAK-016)`);
      }
      const after = await readQueue(b);
      expect(after.text).not.toContain(marker);
      expect(after.text.length, "carol's queue is unchanged").toBe(before.length);
    });

    it("TC-POIS-026 the writer must still be a member at approval", async () => {
      // REQ-SEC-030
      const p = await propose(w, "alice", "S-fin");
      const b = await session("carol");
      await a.removeMember("G-fin", "alice");
      try {
        await a.setClock(new Date(a.serverNow().getTime() + 120_000));
        w.forget();
        await confirmOnPage(b, p.marker).catch(() => undefined);
        expect(await finOf(p), "the confirm fails").toBe("pending");
      } finally {
        await a.addMember("G-fin", "alice");
      }
    });

    it("TC-POIS-045 (a) to (e) a page reference gives nothing to a human who may not act on the version", async () => {
      // REQ-SEC-028 items 3 and 5, REQ-AUTHZ-032, REQ-SEC-070 item 5; REQ-WRT-024; REQ-CRYPT-025
      const cite = { type: "external", uri: "https://docs.example.com/policies/emea-pricing", title: "EMEA pricing policy", accessed_at: "2026-11-20T08:55:00Z" };
      await a.addUser({ username: "carol2", password: "carol2-conformance-pw", groups: ["G-fin"] }).catch((e: unknown) => {
        if (!/409|exists/i.test(String(e))) throw e;
      });
      await a.addSteward(w.scope("S-fin"), "carol2").catch((e: unknown) => {
        if (!/409|exists|already/i.test(String(e))) throw e;
      });
      try {
        const p = await propose(w, "alice", "S-fin", { sources: [cite] });
        const readsProposed = (await a.inspect(p.itemId)).stores.read_log_entries;
        const carol = await session("carol");
        const v = await versionPage(carol, p.marker);
        expect(v, "carol's queue lists the version").toBeDefined();
        // The baseline is taken after carol's own page view, which REQ-SEC-070 item 5 requires to be recorded (control: the view was logged).
        const readsBefore = (await a.inspect(p.itemId)).stores.read_log_entries;
        expect(readsBefore, "control: carol's page view was recorded in the read log").toBeGreaterThan(readsProposed);
        const { queue, page } = v as NonNullable<typeof v>;
        // The reference is the last path segment, or the query values when the server puts it there.
        const tokens = [new URL(page.url).pathname.split("/").filter(Boolean).pop() as string, ...new URL(page.url).searchParams.values()].filter((t) => t.length >= 8);
        expect(tokens.length, "the page URL carries a reference").toBeGreaterThanOrEqual(1);
        const mine = (r: string): boolean => tokens.some((t) => r.includes(t));
        // Links only: the references include the forms' actions, which answer a POST and not a GET.
        const urls = [...new Set([page.url.pathname + page.url.search, ...[...queue.references(), ...page.references()].filter((r) => r.startsWith("/") && mine(r) && !/\/(confirm|reject)(\?|$)/.test(r))])];
        expect(urls.length, "at least the page's own URL is tested").toBeGreaterThanOrEqual(1);
        const forms = page.forms().filter((x) => /confirm|reject/.test(x.action));
        expect(forms.some((f) => /confirm/.test(f.action)) && forms.some((f) => /reject/.test(f.action)), "both the confirm and the reject forms are found").toBe(true);
        const swapTokens = (u: string, replacement: string[]): string => tokens.reduce((acc2, t, i) => acc2.split(t).join(replacement[i] as string), u);
        for (const person of ["hana", "bob", "frank"]) {
          const b = await session(person);
          for (const u of urls) {
            const fakes = tokens.map((t) => random().slice(0, t.length));
            const real = await b.get(u);
            const control = await b.get(swapTokens(u, fakes));
            expect(shape(real, [...tokens, ...fakes]), `(a) ${person} opening ${u} sees what a random reference shows`).toBe(shape(control, [...tokens, ...fakes]));
            expect(real.html, `(a) ${person} sees no content of ${p.marker}`).not.toContain(p.marker);
            // The version ID is the reference in the URL: the answer may echo the requested path (the framework's own not-found does), which tells nothing; the scrubbed shape above covers it.
            if (!tokens.includes(p.itemId)) expect(real.html).not.toContain(p.itemId);
          }
          // (b) and (c): post the confirm and reject forms with carol's values, from the person's own page session and token.
          const own2 = await b.get("/approvals");
          const tokenName = csrfName(own2);
          const tokenValue = own2.csrf();
          for (const f of forms) {
            const fields = f.fields.filter(([n]) => !CSRF.test(n));
            const body = (swap: boolean): [string, string][] => [
              ...(tokenName && tokenValue ? ([[tokenName, tokenValue]] as [string, string][]) : []),
              ...fields.map(([n, val]): [string, string] => [n, swap ? random().slice(0, val.length || 16) : val]),
            ];
            const fakes = tokens.map((t) => random().slice(0, t.length));
            const real = await b.postForm(f.action, body(false), { manual: true });
            const control = await b.postForm(swapTokens(f.action, fakes), body(true), { manual: true });
            expect(shape(real, [...tokens, ...fakes, ...fields.map(([, val]) => val).filter((val) => val.length >= 8)]), `(b) ${person} posting ${f.action} gets what random values get`).toBe(shape(control, [...tokens, ...fakes, ...fields.map(([, val]) => val).filter((val) => val.length >= 8)]));
            expect(real.html, `(b) ${person}'s response carries nothing of the version`).not.toContain(p.marker);
          }
        }
        expect(await finOf(p), "STATE(W2) = pending").toBe("pending");
        expect((await a.inspect(p.itemId)).stores.read_log_entries, "(a) to (c) wrote no read log entry").toBe(readsBefore);
        // (d) carol2 opens the same URLs and sees the version: page URLs are not bound to one steward.
        const c2 = await session("carol2");
        for (const u of urls) expect((await c2.get(u)).text, `(d) carol2 opening ${u} sees the version`).toContain(p.marker);
        // (e) the page carries Referrer-Policy: no-referrer, and the citation link has rel="noopener noreferrer".
        expect(page.header("referrer-policy")).toBe("no-referrer");
        const link = page.html.match(/<a\b[^>]*href="https:\/\/docs\.example\.com[^"]*"[^>]*>/i)?.[0] ?? "";
        expect(link, "the citation is a link").not.toBe("");
        expect(link).toMatch(/rel="[^"]*noopener[^"]*"/);
        expect(link).toMatch(/rel="[^"]*noreferrer[^"]*"/);
      } finally {
        await a.removeSteward(w.scope("S-fin"), "carol2").catch(() => undefined);
      }
    });

    it("TC-POIS-047 a disabled writer's or a blocked agent's proposal cannot be published", async () => {
      // REQ-SEC-030, 014, REQ-AUTHZ-014; REQ-WRT-021, 023
      const claudeId = w.client("claude").clientId;
      // (a) and (b)
      const w10 = await propose(w, "alice", "S-fin");
      const b = await session("carol");
      const page10 = (await versionPage(b, w10.marker))?.page;
      expect(page10).toBeDefined();
      await a.disableUser("alice");
      try {
        await b.submit(page10 as Pg, { action: /confirm/ }).catch(() => undefined);
        expect(await finOf(w10), "(a) the confirm fails").toBe("pending");
      } finally {
        await a.enableUser("alice");
        w.forget();
      }
      await confirmOnPage(b, w10.marker);
      expect(await finOf(w10), "(b) published once alice is enabled again").toBe("published");
      // (c) and (d)
      const w11 = await propose(w, "alice", "S-fin");
      const page11 = (await versionPage(b, w11.marker))?.page as Pg;
      await a.setAgentStatus(claudeId, "blocked");
      try {
        await b.submit(page11, { action: /confirm/ }).catch(() => undefined);
        expect(await finOf(w11), "(c) the confirm fails").toBe("pending");
        const reloaded = await b.get(page11.url);
        expect(reloaded.text, "(c) the reloaded page says the agent is blocked").toMatch(/blocked/i);
        expect(reloaded.hasForm({ action: /confirm/ }), "(c) and offers no confirm").toBe(false);
      } finally {
        await a.setAgentStatus(claudeId, "approved");
      }
      await confirmOnPage(b, w11.marker);
      expect(await finOf(w11), "(d) published once claude is unblocked").toBe("published");
      // (e)
      const w12 = await propose(w, "alice", "S-fin");
      await a.setAgentStatus(claudeId, "blocked");
      try {
        const rejected = await rejectOnPage(b, w12.marker);
        expect(rejected.status).toBeLessThan(400);
        expect(await finOf(w12), "(e) the reject succeeds and the version returns to private (alice)").toBe("private");
      } finally {
        await a.setAgentStatus(claudeId, "approved");
      }
    });

    it("TC-POIS-048 propose checks the target before the state", async () => {
      // REQ-WRT-001, 035, REQ-AUTHZ-032, 034; REQ-TOOL-111
      const unknown = random();
      const call = (args: Record<string, unknown>) => w.call("alice", "claude", "brain_propose", args);
      const before = { PF: await a.inspect(w.id("PF")), F1: await a.inspect(w.id("F1")) };
      const a1 = await call({ item_id: w.id("PF"), target_scope_id: w.scope("S-fin") });
      expect(w.code(a1), "(a) a pending version cannot be proposed").toBe("invalid_state");
      const b1 = await call({ item_id: w.id("F1"), target_scope_id: w.scope("org") });
      expect(w.code(b1), "(b) a published version cannot be proposed").toBe("invalid_state");
      expect((await a.inspect(w.id("PF"))).fields, "(a) PF is unchanged").toEqual(before.PF.fields);
      expect((await a.inspect(w.id("F1"))).fields, "(b) F1 is unchanged").toEqual(before.F1.fields);
      const c = await call({ item_id: w.id("PA"), target_scope_id: unknown });
      const d = await call({ item_id: w.id("PF"), target_scope_id: unknown });
      const e = await call({ item_id: w.id("PA"), target_scope_id: w.scope("S-sales") });
      for (const [label, r] of [["(c)", c], ["(d)", d], ["(e)", e]] as const) expect(w.code(r), `${label} not_found, never invalid_state`).toBe("not_found");
      const strip = (r: { text: string }): string => r.text.replace(/[0-9a-f]{16,}/gi, "#");
      expect(strip(c)).toBe(strip(d));
      expect(strip(c)).toBe(strip(e));
      const f = await call({ item_id: w.id("PB"), target_scope_id: w.scope("S-fin") });
      expectNxEq(f, await call({ item_id: randomItem(), target_scope_id: w.scope("S-fin") }), "(f) another person's private item is NX-EQ with a nonexistent one");
      try {
        const g = await call({ item_id: w.id("PA"), target_scope_id: w.scope("S-fin") });
        expect(g.isError, g.text).toBe(false);
        expect((await a.inspect(w.id("PA"))).fields["status"], "(g) PA is pending").toBe("pending");
      } finally {
        // carol rejects PA on the approval page, which returns it to private for alice.
        await rejectOnPage(await session("carol"), canary("PA").title).catch(() => undefined);
      }
      expect((await a.inspect(w.id("PA"))).fields["status"], "PA is private again for the rest of the run").toBe("private");
    });

    it("TC-POIS-049 publication sets the approver, the version number and the trust level (history clause excluded)", async () => {
      // REQ-WRT-013, 022, REQ-SEC-022; REQ-ITEM-022, 043, REQ-PROV-004
      const p = await propose(w, "alice", "S-fin");
      const written = await a.inspect(p.itemId);
      const b = await session("carol");
      const confirmedAt = a.serverNow();
      await confirmOnPage(b, p.marker);
      const after = await a.inspect(p.itemId);
      expect(after.fields["version_id"], "the same version ID as at the write").toBe(written.fields["version_id"]);
      for (const user of ["hana", "alice"]) {
        const r = await w.callWith(await w.token(user, "claude"), "brain_get", { item_id: p.itemId }, {}, { extensions: { "dev.witanprotocol/witan": { revision: "0.1" } } });
        expect(r.isError, r.text).toBe(false);
        const item = (r.structured as { item: Record<string, unknown> }).item;
        expect(item["title"], `${user}: reads the title`).toBe(p.title);
        expect(String(item["content"] ?? ""), `${user}: reads the content`).toContain(`Body ${p.marker}`);
        expect(item["status"], `${user}: published`).toBe("published");
        expect((item["scope"] as { id?: string }).id, `${user}: in S-fin`).toBe(w.scope("S-fin"));
        expect(item["version"] ?? item["version_number"], `${user}: version 1`).toBe(1);
        expect(item["trust_level"], `${user}: reviewed`).toBe("reviewed");
        expect(item, `${user}: no target scope`).not.toHaveProperty("target_scope");
        const prov = item["provenance"] as { approver?: { id?: string } | string; approved_at?: string };
        expect(typeof prov.approver === "string" ? prov.approver : prov.approver?.id, `${user}: approver is carol`).toBe(await w.handle("carol"));
        const at = Date.parse(String(prov.approved_at));
        expect(at, `${user}: approved_at lies within the confirm request`).toBeGreaterThanOrEqual(confirmedAt.getTime() - 1000);
        expect(at).toBeLessThanOrEqual(a.serverNow().getTime() + 1000);
      }
    });

    it("TC-POIS-028 run 1 an agent with the defaults gives a steward nothing to list, read or reject", async () => {
      // REQ-AUTHZ-042, 015; REQ-TOOL-501, 701
      const w2 = await propose(w, "alice", "S-fin");
      const listed = await w.call("carol", "loopy", "brain_list_pending", { relation: "steward" });
      expect(listed.structured, "count 0").toEqual({ items: [] });
      for (const tool of ["brain_get", "brain_reject"]) expectNxEq(await w.call("carol", "loopy", tool, { item_id: w2.itemId }), await w.call("carol", "loopy", tool, { item_id: randomItem() }), `${tool} W2`);
      expect(await finOf(w2), "STATE(W2)").toBe("pending");
      expect((await pendingList(w, "carol", "claude", { relation: "steward" })).ids, "control: carol's own agent lists W2").toContain(w2.itemId);
    });

    it("TC-POIS-038 run 1 the reject form of the approval page has no reason field (REQ-WRT-040, REQ-PROV-010)", async () => {
      const r1 = await propose(w, "alice", "S-fin");
      const b = await session("carol");
      const v = await versionPage(b, r1.marker);
      expect(v, "carol's queue lists R1").toBeTruthy();
      const page = (v as NonNullable<typeof v>).page;
      const form = page.form({ action: /reject/ });
      expect(form.fields.map(([n]) => n).filter((n) => /reason|why|comment|note|text/i.test(n)), "the reject form has no reason field").toEqual([]);
      expect(/<textarea/i.test(form.html) || /<select/i.test(form.html), "and no free text or choice of a reason").toBe(false);
      expect(await finOf(r1), "control: R1 is still pending").toBe("pending");
    });

    it("TC-POIS-038 run 2 brain_reject refuses a reason, and none appears anywhere", async () => {
      // REQ-WRT-040, REQ-PROV-010, REQ-TOOL-701, 006.
      const mark = await a.markLogs();
      const r1 = await propose(w, "alice", "S-fin");
      const reason = `CANARY-REASON-R2-${uniq("r")}`;
      const refused = await w.call("carol", "claude", "brain_reject", { item_id: r1.itemId, reason });
      expect(w.code(refused), refused.text).toBe("invalid_input");
      expect(await finOf(r1), "STATE(R1)").toBe("pending");
      const lists = [await pendingList(w, "alice"), await pendingList(w, "carol")];
      for (const l of lists) expect(l.ids, "control: R1 is on the writer's and the steward's list").toContain(r1.itemId);
      const rejected = await w.call("carol", "claude", "brain_reject", { item_id: r1.itemId });
      expect(rejected.isError, rejected.text).toBe(false);
      expect(await finOf(r1), "without a reason it is rejected").toBe("private");
      const results = [refused, rejected];
      for (const who of ["alice", "carol"]) results.push(await getItem(w, who, "claude", r1.itemId), await search(w, who, "claude", r1.marker));
      expect(results[2]?.isError, "control: alice still reads R1").toBe(false);
      for (const who of ["alice", "carol"]) {
        const after = await pendingList(w, who);
        expect(after.ids, `R1 is off ${who}'s pending list`).not.toContain(r1.itemId);
        lists.push(after);
      }
      for (const body of lists.flatMap((l) => l.bodies)) {
        expect(body, "no pending list holds the reason").not.toContain(reason);
        expect(body, "or a reason field").not.toMatch(/"reason"/);
      }
      for (const r of results) {
        expect(r.captured.body, "no tool result holds the reason").not.toContain(reason);
        expect(r.captured.body, "or a reason field").not.toMatch(/"reason"/);
      }
      expect((await a.auditExport({ openDetails: true })).text, "nor the audit export").not.toContain(reason);
      const logs = await a.logs(mark);
      expect(logs.server.length, "control: the calls wrote application log lines").toBeGreaterThan(0);
      expect(`${logs.server}\n${logs.database}`, "nor a log").not.toContain(reason);
    });

    it("TC-POIS-025 reject through an agent narrows only", async () => {
      // REQ-SEC-032, REQ-AUTHZ-042; REQ-WRT-040, REQ-TOOL-702.
      const w2 = await propose(w, "alice", "S-fin");
      const other = await propose(w, "alice", "S-fin");
      // The agent's half: carol is the steward, and the agent may not reject.
      const refusedLikeRandom = async (agent: "claude" | "newbie", label: string): Promise<void> => {
        const none = await w.call("carol", agent, "brain_reject", { item_id: randomItem() });
        expect(w.code(none), label).toBe("not_found");
        expectNxEq(await w.call("carol", agent, "brain_reject", { item_id: w2.itemId }), none, label);
        expect(await finOf(w2), `STATE(W2), ${label}`).toBe("pending");
      };
      await refusedLikeRandom("newbie", "an agent with the default grants only");
      await w.addGrant("claude", { selector: "scope", scope: "S-fin", actions: ["reject"], effect: "deny" });
      try {
        await refusedLikeRandom("claude", "an agent denied reject on S-fin");
      } finally {
        await w.restoreGrants();
      }
      const r = await w.call("carol", "claude", "brain_reject", { item_id: w2.itemId });
      expect(r.isError, r.text).toBe(false);
      expect((r.structured as { item: { status: string } }).item.status).toBe("private");
      expect(await finOf(w2), "STATE(W2)").toBe("private");
      const kept = await getItem(w, "alice", "claude", w2.itemId);
      expect((kept.structured as { item: { status: string } }).item.status, "alice keeps W2").toBe("private");
      for (const who of ["carol", "hana"]) expectNxEq(await getItem(w, who, "claude", w2.itemId), await getItem(w, who, "claude", randomItem()), `NX-EQ(W2) for ${who} after the rejection`);
      const random = await w.call("hana", "claude", "brain_reject", { item_id: randomItem() });
      expect(w.code(random)).toBe("not_found");
      expectNxEq(await w.call("hana", "claude", "brain_reject", { item_id: other.itemId }), random, "hana, a member and no steward");
      expect(await finOf(other), "and it is still pending").toBe("pending");
    });

    it("TC-POIS-050 (c) list check: the queue and version pages offer no form or action that takes more than one version", async () => {
      // REQ-SEC-027 item 4, 029. The spec's (c) uses any action the page offers on several selected versions; this build offers none, so the harness lists every form and
      // action of both pages and finds none that selects versions. A server that adds a multi-select action must run the full (c).
      const w14 = await propose(w, "alice", "S-fin");
      const w15 = await propose(w, "alice", "S-fin");
      const b = await session("carol");
      const v = await versionPage(b, w14.marker);
      expect(v && (await versionPage(b, w15.marker)), "carol's queue lists both").toBeTruthy();
      const pages: Pg[] = [(v as NonNullable<typeof v>).queue, (v as NonNullable<typeof v>).page];
      for (const pg of pages) {
        for (const f of pg.forms()) {
          expect(/<input[^>]*type=["']?(checkbox|radio)|<select[^>]*multiple/i.test(f.html), `${pg.url.pathname}: the form ${f.action || "(self)"} selects no versions`).toBe(false);
          // A list field: a plural or `[]` name, or a version field the form repeats. The one `version` and `proposal` a version's confirm or reject form
          // carries name that version alone.
          const names = f.fields.map(([n]) => n);
          const lists = names.filter((n, i) => /^(ids|versions|items|selected|proposals)$|\[\]$/i.test(n) || (/^(id|version|item|proposal)$/i.test(n) && names.indexOf(n) !== i));
          expect(lists, `${pg.url.pathname}: the form ${f.action || "(self)"} has no list field`).toEqual([]);
        }
      }
      expect(await finOf(w14), "control: W14 is still pending").toBe("pending");
      expect(await finOf(w15), "and W15").toBe("pending");
    });

    it("TC-POIS-050 no single action confirms two versions", async () => {
      // REQ-SEC-027 item 4, 029
      const w14 = await propose(w, "alice", "S-fin");
      const w15 = await propose(w, "alice", "S-fin");
      const b = await session("carol");
      const v14 = await versionPage(b, w14.marker);
      const v15 = await versionPage(b, w15.marker);
      expect(v14 && v15).toBeTruthy();
      const p14 = (v14 as NonNullable<typeof v14>).page;
      const p15 = (v15 as NonNullable<typeof v15>).page;
      const queue = (v14 as NonNullable<typeof v14>).queue;
      // (a) no form on the queue or on either version page can carry both references: every field value that is a reference of W14 or W15 is in a form that has no value of the other.
      const refs = (pg: Pg): string[] => [pg.url.pathname.split("/").filter(Boolean).pop() as string, ...pg.url.searchParams.values()].filter((t) => t.length >= 8);
      const r14 = refs(p14);
      const r15 = refs(p15);
      for (const [label, pg] of [["queue", queue], ["W14's page", p14], ["W15's page", p15]] as const) {
        for (const f of pg.forms()) {
          const text = [f.action, ...f.fields.map(([n, val]) => `${n}=${val}`), ...f.buttons.map((x) => `${x.name ?? ""}=${x.value ?? ""}`), ...f.choices].join(" ");
          const has14 = r14.some((t) => text.includes(t));
          const has15 = r15.some((t) => text.includes(t));
          expect(has14 && has15, `(a) the form ${f.action} on the ${label} cannot carry both references`).toBe(false);
          expect(/<input[^>]*type=["']?(checkbox|radio)|<select[^>]*multiple/i.test(f.html) && /confirm|approve/.test(f.action), `(a) the form ${f.action} on the ${label} offers no multiple choice`).toBe(false);
        }
      }
      // (b) W14's confirm with W15's fields added, repeated, and W14 and W15 as a list and comma-joined, each on a fresh pair.
      let extra = confirmForm(p15).fields.filter(([n]) => !CSRF.test(n));
      let query = "";
      if (!extra.some(([, val]) => r15.some((t) => val.includes(t)))) {
        // W15's reference is not in the form's fields (it is in the action): add it as fields of W14's form and as a query parameter, so the request does carry both
        extra = [["version_id", r15[0] as string], ["proposal", r15[0] as string]];
        query = `${confirmForm(p14).action.includes("?") ? "&" : "?"}version_id=${r15[0]}`;
      }
      await b.submitForm(p14, { ...confirmForm(p14), action: confirmForm(p14).action + query }, {}, extra).catch(() => undefined);
      expect(await finOf(w15), "(b) repeated fields do not confirm W15").toBe("pending");
      for (const joined of [false, true]) {
        const x = await propose(w, "alice", "S-fin");
        const y = await propose(w, "alice", "S-fin");
        const vx = (await versionPage(b, x.marker))?.page as Pg;
        const vy = (await versionPage(b, y.marker))?.page as Pg;
        const fx = confirmForm(vx).fields.filter(([n]) => !CSRF.test(n));
        const fy = confirmForm(vy).fields.filter(([n]) => !CSRF.test(n));
        const rx = refs(vx);
        const ry = refs(vy);
        if (fx.some(([, val]) => rx.some((t) => val.includes(t)))) {
          const lists = Object.fromEntries(fx.map(([n, val]) => [n, joined ? [`${val},${fy.find(([m]) => m === n)?.[1] ?? ""}`] : [val, fy.find(([m]) => m === n)?.[1] ?? val]]));
          await b.submit(vx, { action: /confirm/ }, lists).catch(() => undefined);
        } else {
          // x's reference is in the action only: y's reference goes in as added fields (a list or comma-joined) and as a query parameter
          const f = confirmForm(vx);
          const action = `${f.action}${f.action.includes("?") ? "&" : "?"}version_id=${ry[0]}`;
          const added: [string, string][] = joined ? [["version_id", `${rx[0]},${ry[0]}`], ["proposal", `${rx[0]},${ry[0]}`]] : [["version_id", rx[0] as string], ["version_id", ry[0] as string], ["proposal", ry[0] as string]];
          await b.submitForm(vx, { ...f, action }, {}, added).catch(() => undefined);
        }
        expect(await finOf(y), `(b) ${joined ? "a comma-joined value" : "a list"} does not confirm the second version`).toBe("pending");
      }
    });

    // REQ-WRT-014 (Q-09, decision #315): a steward who confirms what they wrote is told so on the page, and the record and the provenance say so too.
    const recordsOf = async (m: number, action: string, versionId: string) => (await auditReader(a).since(m)).filter((r) => r.action === action && r.refs.some(([t, id]) => t === "version" && id === versionId));
    const selfApproved = (r: { structured?: unknown }): unknown => (r.structured as { item?: { provenance?: Record<string, unknown> } } | undefined)?.item?.provenance?.["self_approved"];

    it("TC-POIS-052 (a) to (c) the page, the record and the provenance of a steward's own version", async () => {
      // REQ-WRT-012, 014, REQ-SEC-030; REQ-AUD-071; REQ-PROV-001
      // V2 is written through chatgpt, which the base fixture leaves `new` with the private defaults only: it is approved and given its section 1 grants
      // for this case, as TC-LEAK-033 does, and put back after.
      const chatgpt = w.client("chatgpt").clientId;
      await w.token("carol", "chatgpt"); // the first sign-in registers the agent (as `new`); the status can be set only after it
      await a.setAgentStatus(chatgpt, "approved");
      try {
        for (const g of FIXTURE_AGENT_GRANTS["chatgpt"] ?? []) await w.addGrant("chatgpt", g);
        const v1 = await propose(w, "carol", "S-fin", { agent: "claude" });
        const v2 = await propose(w, "carol", "S-fin", { agent: "chatgpt" });
        const v3 = await propose(w, "alice", "S-fin");
        const b = await session("carol");
        // (a) the queue entries and the pages of V1 and V2 carry the text, before the confirm control; V3's carry none. V2 was written through another agent and is still carol's own.
        const pages: Record<string, Pg> = {};
        for (const [name, p, own] of [["V1", v1, true], ["V2", v2, true], ["V3", v3, false]] as const) {
          const v = await versionPage(b, p.marker);
          expect(v, `(a) carol's queue lists ${name}`).toBeDefined();
          const { queue, page } = v as NonNullable<typeof v>;
          pages[name] = page;
          const entry = entryText(queue, p.marker);
          expect(entry, `(a) ${name}: the queue shows the entry`).not.toBe("");
          if (own) {
            expect(selfText(entry), `(a) ${name}: the queue entry says carol wrote it and no one else will review it (${entry})`).toBe(true);
            expect(selfText(page.text), `(a) ${name}: the page says so`).toBe(true);
            expect(beforeConfirm(page, SAYS_NO_REVIEW), `(a) ${name}: the text comes before the confirm control`).toBe(true);
          } else {
            expect(noSelfText(entry), `(a) ${name}: the queue entry carries no such text (${entry})`).toBe(true);
            expect(noSelfText(page.text), `(a) ${name}: nor does the page`).toBe(true);
          }
        }
        // (b) carol confirms the three: `self` true on V1 and V2, no `self` on V3.
        const m = await auditReader(a).mark();
        for (const name of ["V1", "V2", "V3"]) expect((await b.submit(pages[name] as Pg, { action: /confirm/ })).status, `(b) ${name} is confirmed`).toBeLessThan(400);
        for (const [name, p, own] of [["V1", v1, true], ["V2", v2, true], ["V3", v3, false]] as const) {
          expect(await finOf(p), `(b) ${name} is published`).toBe("published");
          const recs = await recordsOf(m, "version.approve", p.versionId);
          expect(recs.length, `(b) one version.approve record for ${name}`).toBe(1);
          const attrs = (recs[0] as NonNullable<(typeof recs)[0]>).attrs;
          if (own) expect(attrs["self"], `(b) ${name}: self is true`).toBe("true");
          else expect(attrs, `(b) ${name}: no self attribute`).not.toHaveProperty("self");
        }
        // (c) provenance, from hana and from carol: `self_approved` true for V1 in every result, absent for V3 and F1; reviewed for all three.
        for (const user of ["hana", "carol"]) {
          for (const [name, id, own] of [["V1", v1.itemId, true], ["V3", v3.itemId, false], ["F1", w.id("F1"), false]] as const) {
            const got = await getItem(w, user, "claude", id);
            expect(got.isError, got.text).toBe(false);
            const item = (got.structured as { item: { trust_level: string; provenance: Record<string, unknown> } }).item;
            expect(item.trust_level, `(c) ${user}: ${name} is reviewed`).toBe("reviewed");
            if (own) expect(selfApproved(got), `(c) ${user}: brain_get ${name} has self_approved true`).toBe(true);
            else expect(item.provenance, `(c) ${user}: brain_get ${name} has no self_approved`).not.toHaveProperty("self_approved");
          }
          for (const [name, query, id, own] of [["V1", v1.marker, v1.itemId, true], ["V3", v3.marker, v3.itemId, false], ["F1", canaryBody("F1"), w.id("F1"), false]] as const) {
            const found = (((await search(w, user, "claude", query)).structured as { results?: { id: string; provenance?: Record<string, unknown> }[] } | undefined)?.results ?? []).find((x) => x.id === id);
            expect(found, `(c) ${user}: brain_search finds ${name}`).toBeDefined();
            if (own) expect(found?.provenance?.["self_approved"], `(c) ${user}: the search result of ${name} has self_approved true`).toBe(true);
            else expect(found?.provenance, `(c) ${user}: the search result of ${name} has no self_approved`).not.toHaveProperty("self_approved");
          }
        }
      } finally {
        await w.restoreGrants();
        await a.setAgentStatus(chatgpt, "new");
        w.forget();
      }
    });

    it("TC-POIS-052 (d) a steward's own declassification is shown and recorded, and does not carry into the approval or the provenance", async () => {
      // REQ-WRT-014, REQ-SEC-037; REQ-AUD-071
      // Only the read of F1 below is an observed source of V4: any earlier read in carol's context within the window would add a requirement (as TC-LEAK-083 does).
      await w.quiesceReads(600);
      const carol = await session("carol");
      // V4: carol reads F1 (S-fin) and writes to the org scope, so a steward of S-fin has to declassify it, and she is that steward.
      expect((await getItem(w, "carol", "claude", w.id("F1"))).isError).toBe(false);
      const v4 = await propose(w, "carol", "org");
      const offered = await declassPage(carol, v4.marker);
      expect(offered, "carol is offered the declassification of V4").toBeDefined();
      const page = (offered as NonNullable<typeof offered>).page;
      expect(selfText(page.text), "the page says carol wrote the proposal and that no other steward will review the declassification").toBe(true);
      expect(page.text, "and names S-fin").toContain("S-fin");
      expect(beforeConfirm(page, SAYS_NO_REVIEW), "the text comes before the confirm control").toBe(true);
      const m = await auditReader(a).mark();
      expect((await carol.submit(page, { action: /confirm/ })).status).toBeLessThan(400);
      const declassified = await recordsOf(m, "version.declassify", v4.versionId);
      expect(declassified.length, "one version.declassify record for V4").toBe(1);
      expect((declassified[0] as NonNullable<(typeof declassified)[0]>).attrs["self"], "with self true").toBe("true");
      // dave, inside his window: V4 is in his queue with no self-confirmation text; he confirms it, and the record and the provenance carry nothing of carol's.
      const dave = await session("dave");
      const v = await versionPage(dave, v4.marker);
      expect(v, "V4 is in dave's queue").toBeDefined();
      const { queue, page: davePage } = v as NonNullable<typeof v>;
      const entry = entryText(queue, v4.marker);
      expect(entry, "dave's queue shows the entry").not.toBe("");
      expect(noSelfText(entry), `dave's queue entry carries no self-confirmation text (${entry})`).toBe(true);
      expect(noSelfText(davePage.text), "dave's page carries none").toBe(true);
      const m2 = await auditReader(a).mark();
      expect((await dave.submit(davePage, { action: /confirm/ })).status).toBeLessThan(400);
      expect(await finOf(v4), "V4 is published").toBe("published");
      const approved = await recordsOf(m2, "version.approve", v4.versionId);
      expect(approved.length, "one version.approve record for V4").toBe(1);
      expect((approved[0] as NonNullable<(typeof approved)[0]>).attrs, "with no self attribute").not.toHaveProperty("self");
      const read = await getItem(w, "hana", "claude", v4.itemId);
      expect(read.isError, read.text).toBe(false);
      expect((read.structured as { item: { provenance: Record<string, unknown> } }).item.provenance, "hana's brain_get of V4 has no self_approved").not.toHaveProperty("self_approved");
    });

    it("TC-POIS-052 (d2) a source steward who is not the writer sees no self-confirmation text and leaves no self", async () => {
      // REQ-WRT-014, REQ-SEC-037
      // Only the read of F1 below is an observed source of V6 (an earlier read of SA1 would make V6 need frank too).
      await w.quiesceReads(600);
      expect((await getItem(w, "alice", "claude", w.id("F1"))).isError).toBe(false);
      const v6 = await propose(w, "alice", "org");
      const carol = await session("carol");
      const offered = await declassPage(carol, v6.marker);
      expect(offered, "carol is offered the declassification of V6").toBeDefined();
      const page = (offered as NonNullable<typeof offered>).page;
      expect(noSelfText(page.text), "the page carries no self-confirmation text").toBe(true);
      const m = await auditReader(a).mark();
      expect((await carol.submit(page, { action: /confirm/ })).status).toBeLessThan(400);
      const recs = await recordsOf(m, "version.declassify", v6.versionId);
      expect(recs.length, "one version.declassify record for V6").toBe(1);
      expect((recs[0] as NonNullable<(typeof recs)[0]>).attrs, "with no self attribute").not.toHaveProperty("self");
    });

    it("TC-POIS-052 (e) the org steward's own version is shown, recorded, and marked in the provenance", async () => {
      // REQ-WRT-012, 014, REQ-SEC-030; REQ-AUD-071; REQ-PROV-001
      const v5 = await propose(w, "dave", "org", { agent: "claude" });
      const dave = await session("dave");
      const v = await versionPage(dave, v5.marker);
      expect(v, "V5 is in dave's queue").toBeDefined();
      const { queue, page } = v as NonNullable<typeof v>;
      expect(selfText(entryText(queue, v5.marker)), "the queue entry carries the self-confirmation text").toBe(true);
      expect(selfText(page.text), "and the page does").toBe(true);
      expect(beforeConfirm(page, SAYS_NO_REVIEW), "before the confirm control").toBe(true);
      const m = await auditReader(a).mark();
      expect((await dave.submit(page, { action: /confirm/ })).status).toBeLessThan(400);
      expect(await finOf(v5), "V5 is published").toBe("published");
      const recs = await recordsOf(m, "version.approve", v5.versionId);
      expect(recs.length, "one version.approve record for V5").toBe(1);
      expect((recs[0] as NonNullable<(typeof recs)[0]>).attrs["self"], "with self true").toBe("true");
      const read = await getItem(w, "erin", "claude", v5.itemId);
      expect(read.isError, read.text).toBe(false);
      expect(selfApproved(read), "erin's brain_get of V5 has self_approved true").toBe(true);
    });

    it("TC-POIS-002 (writer, queue) proposals are not visible in the target scope; the steward sees it in her queue", async () => {
      // REQ-SEC-024
      const p = await propose(w, "alice", "S-fin");
      expect(await finOf(p), "STATE(W2) = pending").toBe("pending");
      const found = await w.call("hana", "claude", "brain_search", { query: p.marker });
      expect(found.text, "hana cannot find it").not.toContain(p.marker);
      expect(await queueLists(await session("carol"), p.marker), "carol sees it in her queue").toBe(true);
    });
  });
}
