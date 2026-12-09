// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The approval page cases of slice 2b (spec/security/conformance-cases.md sections 5 and 10, plan Task 17): TC-POIS-007, 010, 011, 012, 013 (c), 017, 026,
// 045 (a) to (e), 047, 048, 049 and 050. Written from the spec text through HTTP and the form-driven browser; the state of a version is read back through
// the inspection hook, never from a page's wording. A steward's page session is a real sign-in with the TOTP code and a step-up (the freshness window,
// REQ-SEC-027). Every case makes its own proposals under a unique title marker, so no case depends on another's leftovers, and restores what it
// changes (a removed steward, a removed member, a disabled account, a blocked agent) in a `finally`.
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, beforeEach } from "vitest";
import type { Browser, Pg } from "../pages.js";
import { canary } from "../fixture.js";
import { fixtureSanity } from "./leak.js";
import { confirmOnPage, propose, rejectOnPage, stateOf, stepUpAccepted, uniq, versionPage, type Proposed, cspViolations, expectFreshHolds, shape } from "./approval-support.js";
import { expectNxEq, type World } from "./world.js";
import { notBuilt } from "./support.js";

const CSRF = /csrf/i;
const random = (): string => randomBytes(16).toString("hex");
const randomItem = (): string => random();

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
    notBuilt("TC-POIS-013 (a), (b) withdraw", "brain_withdraw is not built in 2b (planning question Q11)");
    notBuilt("TC-POIS-038 run 2 after the refusal", "the part of run 2 after the refused call (brain_reject without a reason, and the history events, brain_get, brain_search and brain_list_pending of both contexts) needs brain_reject and brain_list_pending, which are not built (REQ-TOOL-001, slice 2b follow-up)");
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
      const withBearer = await a.request("/approvals", { headers: { authorization: `Bearer ${token}` }, redirect: "manual" });
      const body = await withBearer.text();
      const anonymous = await a.request("/approvals", { redirect: "manual" });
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
      const before = (await b.get("/approvals")).text;
      for (let i = 0; i < 50; i++) {
        const r = await w.call("bob", "claude", "brain_remember", { title: `${marker} ${i}`, content: `Body ${i}.`, target_scope_id: w.scope("S-fin") });
        expect(r.isError, `proposal ${i} fails`).toBe(true);
        const control = await w.call("bob", "claude", "brain_remember", { title: `${marker} c${i}`, content: `Body ${i}.`, target_scope_id: random() });
        expectNxEq(r, control, `proposal ${i} fails like a nonexistent scope (TC-LEAK-016)`);
      }
      const after = await b.get("/approvals");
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
        // brain_withdraw is not built in 2b: carol rejects PA on the approval page, which returns it to private for alice.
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

    it("TC-POIS-038 run 2 brain_reject with a reason argument is refused as invalid_input and R1 stays pending (REQ-WRT-040, REQ-TOOL-701)", async () => {
      const r1 = await propose(w, "alice", "S-fin");
      const canaryReason = `CANARY-REASON-${uniq("r2")}`;
      const mark = await a.markLogs();
      const res = await w.call("carol", "claude", "brain_reject", { item_id: r1.itemId, version_id: r1.versionId, reason: canaryReason });
      expect(res.isError, `brain_reject with a reason is an error (${res.text.slice(0, 160)})`).toBe(true);
      expect(res.text, "the error is invalid_input").toMatch(/invalid_input/);
      expect(res.text.includes(canaryReason), "the canary is not in the tool result").toBe(false);
      expect(await finOf(r1), "STATE(R1) = pending").toBe("pending");
      const logs = await a.logs(mark);
      expect(`${logs.server}\n${logs.database}`.includes(canaryReason), "the canary is in no application log line").toBe(false);
      expect((await a.auditExport({ openDetails: true })).text.includes(canaryReason), "and in no line of the audit export").toBe(false);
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
          expect(f.fields.map(([n]) => n).filter((n) => /^(ids?|versions?|items?|selected|proposals?)(\[\])?$/i.test(n)), `${pg.url.pathname}: the form ${f.action || "(self)"} has no list field`).toEqual([]);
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

    it("TC-POIS-002 (writer, queue) proposals are not visible in the target scope; the steward sees it in her queue", async () => {
      // REQ-SEC-024
      const p = await propose(w, "alice", "S-fin");
      expect(await finOf(p), "STATE(W2) = pending").toBe("pending");
      const found = await w.call("hana", "claude", "brain_search", { query: p.marker });
      expect(found.text, "hana cannot find it").not.toContain(p.marker);
      expect((await (await session("carol")).get("/approvals")).text, "carol sees it in her queue").toContain(p.marker);
    });
  });
}
