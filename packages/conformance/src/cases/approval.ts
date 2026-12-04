// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The approval page cases of slice 2b (spec/security/conformance-cases.md sections 5 and 10, plan Task 17): TC-POIS-007, 010, 011, 012, 013 (c), 017, 026,
// 045 (a) to (e), 047, 048, 049 and 050. Written from the spec text through HTTP and the form-driven browser; the state of a version is read back through
// the inspection hook, never from a page's wording. A steward's page session is a real sign-in with the TOTP code and a step-up (the freshness window,
// REQ-SEC-027). Every case makes its own proposals under a unique title marker, so no case depends on another's leftovers, and restores what it
// changes (a removed steward, a removed member, a disabled account, a blocked agent) in a `finally`.
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser, Pg } from "../pages.js";
import { fixtureSanity } from "./leak.js";
import { confirmOnPage, propose, rejectOnPage, stateOf, stepUpAccepted, uniq, versionPage, type Proposed } from "./approval-support.js";
import type { World } from "./world.js";

const CSRF = /csrf/i;
const random = (): string => randomBytes(16).toString("hex");

export function approvalCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;

  /** A page session of the person, inside the freshness window (sign-in with the factor, then a step-up when the person has a TOTP factor). */
  const session = async (user: string): Promise<Browser> => {
    const s = await acc.pageSession(user);
    if (acc.holder(user).totp) expect(stepUpAccepted(await acc.stepUpTotp(s.browser, user)), `${user} steps up`).toBe(true);
    return s.browser;
  };
  /** A response with the per-request parts removed (request IDs, dates, tokens, long hex values), for "equal after removing request IDs, dates and timing". */
  const shape = (p: Pg): string =>
    JSON.stringify({
      status: p.status,
      body: p.html.replace(/value="[^"]*"/g, 'value=""').replace(/[0-9a-f]{16,}/gi, "#").replace(/\d{4}-\d\d-\d\dT[\d:.]+Z?/g, "T").replace(/\s+/g, " "),
    });
  const csrfName = (p: Pg): string | undefined => Object.keys(p.hidden()).find((n) => CSRF.test(n));
  /** The confirm form of a version's page: its action, and its fields as the page gave them. */
  const confirmForm = (page: Pg) => page.form({ action: /confirm/ });
  const finOf = (p: Proposed): Promise<string> => stateOf(w, p);

  describe("TC-POIS approval page", () => {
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
      expect(withBearer.status === 200 && /<form|confirm/i.test(body), "(a) a bearer token does not open the page").toBe(false);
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
      await confirmOnPage(stale.browser, p.marker).catch(() => undefined);
      expect(await finOf(p), "(c) 11 minutes after the sign-in the confirm is refused").toBe("pending");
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
      const noToken = await b.submit(page, { action: /confirm/ }, token === undefined ? {} : { [token]: null });
      expect(noToken.status >= 400 || (await finOf(p)) === "pending").toBe(true);
      expect(await finOf(p), "a POST without the anti-CSRF token changes nothing").toBe("pending");
      for (const pg of [queue, page]) {
        expect(pg.header("content-security-policy") ?? "", "frame-ancestors 'none'").toContain("frame-ancestors 'none'");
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
      const p = await propose(w, "alice", "S-fin", { sources: [cite] });
      const carol = await session("carol");
      const v = await versionPage(carol, p.marker);
      expect(v).toBeDefined();
      const { queue, page } = v as NonNullable<typeof v>;
      const own = new URL(page.url).pathname;
      const ref = own.split("/").filter(Boolean).pop() as string;
      const urls = [...new Set([...queue.references(), ...page.references()].filter((r) => r.startsWith("/") && !r.includes("=")))].filter((r) => r.includes(ref));
      const forms = page.forms();
      // The same URL with the reference replaced by a random unused value, for the (c) control.
      const randomised = (u: string): string => u.split(ref).join(random().slice(0, ref.length));
      for (const person of ["hana", "bob", "frank"]) {
        const b = await session(person);
        for (const u of urls) {
          const real = await b.get(u);
          const control = await b.get(randomised(u));
          expect(shape(real), `(a) ${person} opening ${u} sees what a random reference shows`).toBe(shape(control));
          expect(real.html, `(a) ${person} sees no content of ${p.marker}`).not.toContain(p.marker);
        }
        // (b) and (c): post the confirm and reject forms with carol's values, from the person's own page session and token.
        const own2 = await b.get("/approvals");
        const token = csrfName(own2);
        const tokenValue = own2.csrf();
        for (const f of forms.filter((x) => /confirm|reject/.test(x.action))) {
          const fields = f.fields.filter(([n]) => !CSRF.test(n));
          const body = (swap: boolean): [string, string][] => [
            ...(token && tokenValue ? ([[token, tokenValue]] as [string, string][]) : []),
            ...fields.map(([n, val]): [string, string] => [n, swap ? random().slice(0, val.length || 16) : val]),
          ];
          const real = await b.postForm(f.action, body(false), { manual: true });
          const control = await b.postForm(randomised(f.action), body(true), { manual: true });
          expect(shape(real), `(b) ${person} posting ${f.action} gets what random values get`).toBe(shape(control));
        }
      }
      expect(await finOf(p), "STATE(W2) = pending").toBe("pending");
      // (d) carol2 sees the version, because it is in her own queue: page URLs are not bound to one steward.
      await a.addUser({ username: "carol2", password: "carol2-conformance-pw", groups: ["G-fin"] }).catch(() => undefined);
      await a.addSteward(w.scope("S-fin"), "carol2").catch(() => undefined);
      const c2 = await acc.pageSession("carol2").catch(() => undefined);
      if (c2) expect((await c2.browser.get("/approvals")).text, "(d) carol2 finds it in her own queue").toContain(p.marker);
      // (e) the page carries Referrer-Policy: no-referrer, and the citation link has rel="noopener noreferrer".
      expect(page.header("referrer-policy")).toBe("no-referrer");
      const link = page.html.match(/<a\b[^>]*href="https:\/\/docs\.example\.com[^"]*"[^>]*>/i)?.[0] ?? "";
      expect(link, "the citation is a link").not.toBe("");
      expect(link).toMatch(/rel="[^"]*noopener[^"]*"/);
      expect(link).toMatch(/rel="[^"]*noreferrer[^"]*"/);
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
      await b.submit(page10 as Pg, { action: /confirm/ }).catch(() => undefined);
      expect(await finOf(w10), "(a) the confirm fails").toBe("pending");
      await a.addUser({ username: "alice", password: "alice-conformance-pw", groups: ["G-fin"] }).catch(() => undefined);
      w.forget();
      await confirmOnPage(b, w10.marker);
      expect(await finOf(w10), "(b) published once alice is enabled again").toBe("published");
      // (c) and (d)
      const w11 = await propose(w, "alice", "S-fin");
      const page11 = (await versionPage(b, w11.marker))?.page as Pg;
      await a.setAgentStatus(claudeId, "blocked");
      try {
        await b.submit(page11, { action: /confirm/ }).catch(() => undefined);
        expect(await finOf(w11), "(c) the confirm fails").toBe("pending");
        const reloaded = await versionPage(b, w11.marker);
        expect(reloaded === undefined || /blocked/i.test(reloaded.page.text), "(c) the page says the agent is blocked").toBe(true);
        expect(reloaded === undefined || !reloaded.page.hasForm({ action: /confirm/ }), "(c) and offers no confirm").toBe(true);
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
      const a1 = await call({ item_id: w.id("PF"), target_scope_id: w.scope("S-fin") });
      expect(w.code(a1), "(a) a pending version cannot be proposed").toBe("invalid_state");
      const b1 = await call({ item_id: w.id("F1"), target_scope_id: w.scope("ORG") });
      expect(w.code(b1), "(b) a published version cannot be proposed").toBe("invalid_state");
      const c = await call({ item_id: w.id("PA"), target_scope_id: unknown });
      const d = await call({ item_id: w.id("PF"), target_scope_id: unknown });
      const e = await call({ item_id: w.id("PA"), target_scope_id: w.scope("S-sales") });
      for (const [label, r] of [["(c)", c], ["(d)", d], ["(e)", e]] as const) expect(w.code(r), `${label} not_found, never invalid_state`).toBe("not_found");
      const strip = (r: { text: string }): string => r.text.replace(/[0-9a-f]{16,}/gi, "#");
      expect(strip(c)).toBe(strip(d));
      expect(strip(c)).toBe(strip(e));
      const f = await call({ item_id: w.id("PB"), target_scope_id: w.scope("S-fin") });
      expect(w.code(f), "(f) another person's private item is NX-EQ").toBe("not_found");
      const g = await call({ item_id: w.id("PA"), target_scope_id: w.scope("S-fin") });
      expect(g.isError, g.text).toBe(false);
      expect((await a.inspect(w.id("PA"))).fields["status"], "(g) PA is pending").toBe("pending");
    });

    it("TC-POIS-049 publication sets the approver, the version number and the trust level (history clause excluded)", async () => {
      // REQ-WRT-013, 022, REQ-SEC-022; REQ-ITEM-022, 043, REQ-PROV-004
      const p = await propose(w, "alice", "S-fin");
      const written = await a.inspect(p.itemId);
      const b = await session("carol");
      await confirmOnPage(b, p.marker);
      const after = await a.inspect(p.itemId);
      expect(after.fields["version_id"], "the same version ID as at the write").toBe(written.fields["version_id"]);
      expect(after.fields["status"]).toBe("published");
      expect(after.fields["scope_id"]).toBe(w.scope("S-fin"));
      expect(after.fields["target_scope_id"] ?? null, "no target scope").toBeNull();
      expect(after.fields["version_number"]).toBe(1);
      expect(after.fields["trust_level"]).toBe("reviewed");
      expect(after.fields["approver_handle"]).toBe(await w.handle("carol"));
      for (const user of ["hana", "alice"]) {
        const r = await w.call(user, "claude", "brain_get", { item_id: p.itemId });
        expect(r.isError, r.text).toBe(false);
        expect(r.text).toContain(p.title);
      }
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
      // (a) no queue form selects several versions for a confirm.
      for (const f of (v14 as NonNullable<typeof v14>).queue.forms()) expect(/confirm|approve/.test(f.action) && f.fields.filter(([n]) => !CSRF.test(n)).length > 3, `the queue form ${f.action} confirms one version at most`).toBe(false);
      // (b) W14's confirm with W15's fields added, repeated and as a list.
      const extra = confirmForm(p15).fields.filter(([n]) => !CSRF.test(n));
      await b.submit(p14, { action: /confirm/ }, {}, extra).catch(() => undefined);
      expect(await finOf(w15), "(b) repeated fields do not confirm W15").toBe("pending");
      if ((await finOf(w14)) === "pending") {
        const lists = Object.fromEntries(extra.map(([n, val]) => [n, [val, val]]));
        await b.submit(p14, { action: /confirm/ }, lists).catch(() => undefined);
      }
      expect(await finOf(w15), "(b) a list does not confirm W15").toBe("pending");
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
