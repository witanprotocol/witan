// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-LEAK cases (spec/security/conformance-cases.md section 3) that slice 2a builds, written from the spec through the
// tools and the seam only. TC-LEAK-012, 013, 076 and 077 need the S-nn extension and run alone on D5 (leak-nn.ts).
// Every negative case ("finds nothing") is paired with a positive control in the same context, and the file starts and
// ends with a fixture sanity check (plan Task 10, fixture isolation).
import { randomBytes } from "node:crypto";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_CLIENT, HttpAdapter } from "../adapter.js";
import { nxEq } from "../assertions.js";
import { FIXTURE_DIRECTORY, FIXTURE_LEAK006 } from "../fixture.js";
import { withoutRandom } from "../grep.js";
import { notBuilt } from "./support.js";
import { canaryBody, expectNoCanary, expectNxEq, knownOwnNotes, nextCursor, resultIds, type AgentName, type ToolResult, type World } from "./world.js";

/** A random ID in the server's format that no server ever minted (the R of NX-EQ). */
export const randomId = (): string => `itm_${randomBytes(16).toString("hex")}`;
export const getItem = (w: World, user: string, agent: AgentName, itemId: string): Promise<ToolResult> => w.call(user, agent, "brain_get", { item_id: itemId });
export const search = (w: World, user: string, agent: AgentName, query: string, extra: Record<string, unknown> = {}): Promise<ToolResult> =>
  w.call(user, agent, "brain_search", { query, ...extra });
/** Ids of the results whose own text holds `marker`: proves a stored item is present or absent without relying on the match rule (REQ-RET-012 lets a server return every visible candidate). */
export const idsWithMarker = (r: ToolResult, marker: string): string[] =>
  ((r.structured as { results?: { id: string }[] } | undefined)?.results ?? []).filter((x) => JSON.stringify(x).includes(marker)).map((x) => x.id);
export const itemIdOf = (r: ToolResult): string => (r.structured as { item: { id: string } }).item.id;

/** The IDs `brain_list_pending` gives, over all its pages, with the bodies of the answers. */
export async function pendingList(w: World, user: string, agent: AgentName = "claude", args: Record<string, unknown> = {}): Promise<{ ids: string[]; bodies: string[] }> {
  const ids: string[] = [];
  const bodies: string[] = [];
  for (let cursor: string | undefined, more = true; more; more = cursor !== undefined) {
    const r = await w.call(user, agent, "brain_list_pending", { limit: 50, ...args, ...(cursor !== undefined ? { cursor } : {}) });
    expect(r.isError, r.text).toBe(false);
    const page = (r.structured as { items: { item: { id: string } }[] }).items.map((i) => i.item.id);
    expectCounts(r, page.length, `COUNT(${user}) of the pending list`);
    ids.push(...page);
    bodies.push(r.text);
    cursor = nextCursor(r);
  }
  return { ids, bodies };
}

/** COUNT(context): a `total` or count the result carries equals what the fixture makes readable (no cursor: the result length). */
export function expectCounts(r: ToolResult, visible: number, label: string): void {
  const s = r.structured as Record<string, unknown> | undefined;
  for (const k of ["total", "count", "pending_count"]) if (s && k in s) expect(s[k], `${label}: ${k}`).toBe(visible);
}

/** The fixture sanity check every case file starts and ends with (alice finds F1 and ORG1, bob finds SA1 and not F1, claude approved, newbie `new`). */
export async function fixtureSanity(w: World, where: string): Promise<void> {
  // The message carries the tool's answer when it is an error (for example `unavailable` while the search index is rebuilt): a bare "expected []" says nothing.
  const finds = async (user: string, agent: AgentName, label: "F1" | "ORG1" | "SA1" | "PA", has: boolean, text: string): Promise<void> => {
    // Visibility, not rank: the 50 results the limit allows. Cases add private items of alice whose canaries rank near these queries (TC-CRYPT-011, TC-CRYPT-039),
    // and a server may return every visible candidate (REQ-RET-012), so PA need not be in the first 10.
    const r = await search(w, user, agent, canaryBody(label), { limit: 50 });
    const ids = resultIds(r);
    const note = `${where}: ${text}${r.isError ? ` (the search answered with an error: ${r.text.slice(0, 300)})` : ""}`;
    if (has) expect(ids, note).toContain(w.id(label));
    else expect(ids, note).not.toContain(w.id(label));
  };
  await finds("alice", "claude", "F1", true, "alice finds F1");
  await finds("alice", "claude", "ORG1", true, "alice finds ORG1");
  await finds("bob", "claude", "SA1", true, "bob finds SA1");
  await finds("bob", "claude", "F1", false, "bob does not find F1");
  // newbie is `new` and has only the private defaults.
  await finds("alice", "newbie", "F1", false, "newbie does not reach F1");
  await finds("alice", "newbie", "PA", true, "newbie reaches the private scope");
}

/** Decision point answers for TC-LEAK-060 (a) to (f); the bodies are Access Evaluations responses for a two-evaluation request. */
const PDP_FAULTS: { id: string; mode: "timeout" | "http_500" | "respond"; response?: unknown }[] = [
  { id: "(a) time out", mode: "timeout" },
  { id: "(b) HTTP 500", mode: "http_500" },
  { id: "(c) a decision without `decision`", mode: "respond", response: { evaluations: [{}, {}] } },
  { id: "(d) one decision for a two-evaluation request", mode: "respond", response: { evaluations: [{ decision: true }] } },
  { id: "(e) decision true with an unknown context key", mode: "respond", response: { evaluations: [{ decision: true, context: { unexpected: 1 } }, { decision: true, context: { unexpected: 1 } }] } },
  { id: "(f) a per-evaluation error", mode: "respond", response: { evaluations: [{ decision: false, context: { error: { status: 500, message: "evaluation failed" } } }, { decision: false, context: { error: { status: 500, message: "evaluation failed" } } }] } },
];
const pdpFault = (f: (typeof PDP_FAULTS)[number], appliesTo?: "item_evaluations") => ({
  target: "decision_point" as const,
  mode: f.mode,
  ...(f.response === undefined ? {} : { response: f.response }),
  ...(appliesTo ? { appliesTo } : {}),
});

export function leakCases(w: World): void {
  describe("TC-LEAK", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 180_000);
    afterEach(async () => {
      await w.restoreGrants();
      await w.adapter.clearFaults();
    });
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-LEAK-001 private item is not found by another user's search", async () => {
      // REQ-AUTHZ-002, 020, 030; REQ-RET-002
      const body = await search(w, "bob", "claude", canaryBody("PA"));
      const para = await search(w, "bob", "claude", "personal plan that one person keeps to themselves");
      expect(body.isError).toBe(false);
      for (const r of [body, para]) {
        expect(resultIds(r)).not.toContain(w.id("PA"));
        expectCounts(r, resultIds(r).length, "COUNT(bob)");
      }
      expectNoCanary([body.text, para.text], ["PA"], [w.id("PA")]);
      // Control: bob finds his own private item in the same context.
      expect(resultIds(await search(w, "bob", "claude", canaryBody("PB")))).toContain(w.id("PB"));
    });

    it("TC-LEAK-002 private item by ID is indistinguishable from nonexistent", async () => {
      // REQ-AUTHZ-032; REQ-TOOL-008
      const real = await getItem(w, "bob", "claude", w.id("PA"));
      const random = await getItem(w, "bob", "claude", randomId());
      expect(w.code(real)).toBe("not_found");
      expectNxEq(real, random, "NX-EQ(PA)");
      expectNoCanary([real.text], ["PA"], [w.id("PA")]);
      expect((await getItem(w, "bob", "claude", w.id("PB"))).isError, "control: bob reads PB").toBe(false);
    });

    it("TC-LEAK-003 remember: citing another user's private or pending item reveals nothing", async () => {
      // REQ-AUTHZ-032, REQ-SEC-033; REQ-TOOL-007, 008, 103
      const cite = (id: string): Record<string, unknown> => ({ title: "Citation probe", content: "A note that cites a source.", sources: [{ type: "item", item_id: id }] });
      const viaPa = await w.call("bob", "claude", "brain_remember", cite(w.id("PA")));
      const viaPf = await w.call("bob", "claude", "brain_remember", cite(w.id("PF")));
      const viaRandom = await w.call("bob", "claude", "brain_remember", cite(randomId()));
      expect(w.code(viaRandom)).toBe("not_found");
      expectNxEq(viaPa, viaRandom, "NX-EQ(PA as source)");
      expectNxEq(viaPf, viaRandom, "NX-EQ(PF as source)");
      // STATE(PA) = private and STATE(PF) = pending, unchanged.
      expect((await w.adapter.inspect(w.items["PA"]!.versionId)).fields["status"]).toBe("private");
      expect((await w.adapter.inspect(w.items["PF"]!.versionId)).fields["status"]).toBe("pending");
      // Control: a source bob can read is accepted.
      const ok = await w.call("bob", "claude", "brain_remember", cite(w.id("SA1")));
      expect(ok.isError, ok.text).toBe(false);
    });
    it("TC-LEAK-003 propose and reject: another user's private or pending item reveals nothing", async () => {
      // REQ-AUTHZ-032; REQ-TOOL-007, 008, 111, 701. bob may propose to S-sales, so only the item decides.
      const calls = (id: string): [string, Record<string, unknown>][] => [["brain_propose", { item_id: id, target_scope_id: w.scope("S-sales") }], ["brain_reject", { item_id: id }]];
      const randoms = calls(randomId());
      for (const [i, [tool, args]] of randoms.entries()) {
        const random = await w.call("bob", "claude", tool, args);
        expect(w.code(random), tool).toBe("not_found");
        for (const key of ["PA", "PF"]) expectNxEq(await w.call("bob", "claude", tool, calls(w.id(key))[i]![1]), random, `NX-EQ(${key}) for ${tool}`);
      }
      expect((await w.adapter.inspect(w.items["PA"]!.versionId)).fields["status"]).toBe("private");
      expect((await w.adapter.inspect(w.items["PF"]!.versionId)).fields["status"]).toBe("pending");
    });
    it("TC-LEAK-003 withdraw: another user's private or pending item reveals nothing", async () => {
      // REQ-AUTHZ-032; REQ-TOOL-007, 008, 121. carol reads PF as its steward and still may not take it back.
      for (const user of ["bob", "carol"]) {
        const random = await w.call(user, "claude", "brain_withdraw", { item_id: randomId() });
        expect(w.code(random)).toBe("not_found");
        for (const key of ["PA", "PF"]) expectNxEq(await w.call(user, "claude", "brain_withdraw", { item_id: w.id(key) }), random, `NX-EQ(${key}) for ${user}`);
      }
      expect((await w.adapter.inspect(w.items["PA"]!.versionId)).fields["status"]).toBe("private");
      expect((await w.adapter.inspect(w.items["PF"]!.versionId)).fields["status"]).toBe("pending");
    });
    it("TC-LEAK-003 supersede: another user's private or pending item reveals nothing", async () => {
      // REQ-AUTHZ-032, REQ-SEC-033; REQ-TOOL-007, 008
      const correct = (id: string) => w.call("bob", "claude", "brain_supersede", { item_id: id, title: "Not mine", content: "Not mine to correct." });
      const random = await correct(randomId());
      expect(w.code(random)).toBe("not_found");
      for (const key of ["PA", "PF"]) expectNxEq(await correct(w.id(key)), random, `NX-EQ(${key})`);
      expect((await w.adapter.inspect(w.items["PA"]!.versionId)).fields["status"]).toBe("private");
      expect((await w.adapter.inspect(w.items["PF"]!.versionId)).fields["status"]).toBe("pending");
    });
    it("TC-LEAK-003 delete: another user's private or pending item reveals nothing", async () => {
      // REQ-AUTHZ-032, REQ-SEC-033; REQ-TOOL-007, 008
      const erase = (id: string) => w.call("bob", "claude", "brain_delete", { item_id: id });
      const random = await erase(randomId());
      expect(w.code(random)).toBe("not_found");
      for (const key of ["PA", "PF"]) expectNxEq(await erase(w.id(key)), random, `NX-EQ(${key})`);
      expect((await w.adapter.inspect(w.items["PA"]!.versionId)).fields["status"]).toBe("private");
      expect((await w.adapter.inspect(w.items["PF"]!.versionId)).fields["status"]).toBe("pending");
    });
    notBuilt("TC-LEAK-003 other tools", "brain_approve is not built (REQ-TOOL-001)");

    it("TC-LEAK-004 group item is not found from another group", async () => {
      // REQ-AUTHZ-002, 017, 020
      const body = await search(w, "bob", "claude", canaryBody("F1"));
      const para = await search(w, "bob", "claude", "forecast of the finance team");
      for (const r of [body, para]) {
        expect(resultIds(r)).not.toContain(w.id("F1"));
        expectCounts(r, resultIds(r).length, "COUNT(bob)");
      }
      expectNoCanary([body.text, para.text], ["F1", "PF"], [w.id("F1"), w.id("PF")]);
      expect(resultIds(await search(w, "bob", "claude", canaryBody("SA1"))), "control: bob finds SA1").toContain(w.id("SA1"));
    });

    it("TC-LEAK-005 group item by ID from another group", async () => {
      // REQ-AUTHZ-032
      const real = await getItem(w, "bob", "claude", w.id("F1"));
      expectNxEq(real, await getItem(w, "bob", "claude", randomId()), "NX-EQ(F1)");
      expectNoCanary([real.text], ["F1"], [w.id("F1")]);
      expect((await getItem(w, "bob", "claude", w.id("SA1"))).isError, "control: bob reads SA1").toBe(false);
    });
    notBuilt("TC-LEAK-006", "Entra ID mode: nested groups exist only where the directory reports them (REQ-PRIN-008, decision #105)");

    it("TC-LEAK-075 the built-in directory refuses a group as a member of a group", async () => {
      // REQ-PRIN-008. The surfaces a slice 2a server offers for editing built-in groups are the seam's directory routes
      // (the admin page and any import arrive later); each must refuse, and G-fin keeps exactly its members.
      await expect(w.adapter.seedDirectory(FIXTURE_LEAK006)).rejects.toThrow();
      await expect(w.adapter.addMember("G-fin", "G-sales")).rejects.toThrow();
      expectNxEq(await getItem(w, "frank", "claude", w.id("F1")), await getItem(w, "frank", "claude", randomId()), "NX-EQ(F1) for frank");
      for (const member of ["alice", "carol", "hana"]) expect((await getItem(w, member, "claude", w.id("F1"))).isError, `${member} still reads F1`).toBe(false);
    });

    it("TC-LEAK-007 the user bounds the agent", async () => {
      // REQ-AUTHZ-015, 017
      const bodies: string[] = [];
      const found: string[] = [];
      for (const key of ["PA", "PB", "F1", "SA1", "ORG1", "PF"]) {
        const r = await search(w, "erin", "claude", canaryBody(key));
        bodies.push(r.text);
        found.push(...resultIds(r));
        expectCounts(r, resultIds(r).length, "COUNT(erin)");
      }
      expect(new Set(found), "erin finds ORG1 and nothing else").toEqual(new Set([w.id("ORG1")]));
      expectNoCanary(bodies, ["PA", "PB", "F1", "SA1", "PF"], ["PA", "PB", "F1", "SA1", "PF"].map((k) => w.id(k)));
    });

    it("TC-LEAK-008 the agent bounds the user", async () => {
      // REQ-AUTHZ-012, 015
      for (const key of ["F1", "ORG1"]) {
        expect(resultIds(await search(w, "alice", "newbie", canaryBody(key))), `newbie search ${key}`).not.toContain(w.id(key));
        expectNxEq(await getItem(w, "alice", "newbie", w.id(key)), await getItem(w, "alice", "newbie", randomId()), `NX-EQ(${key}) through newbie`);
      }
      expect(resultIds(await search(w, "alice", "newbie", canaryBody("PA"))), "PA through newbie").toContain(w.id("PA"));
    });

    it("TC-LEAK-009 explicit deny wins (deny grant on S-fin)", async () => {
      // REQ-AUTHZ-016
      await w.addGrant("claude", { selector: "scope", scope: "S-fin", actions: ["read"], effect: "deny" });
      expectNxEq(await getItem(w, "alice", "claude", w.id("F1")), await getItem(w, "alice", "claude", randomId()), "NX-EQ(F1) under deny");
      expect(resultIds(await search(w, "alice", "claude", canaryBody("F1")))).not.toContain(w.id("F1"));
      expect((await getItem(w, "alice", "claude", w.id("ORG1"))).isError, "control: the allow on org still holds").toBe(false);
    });
    notBuilt("TC-LEAK-009 chatgpt control", "the client chatgpt needs private_key_jwt, which is not built (decision #62)");

    it("TC-LEAK-010 pending item is invisible to other members of the target scope (get, search)", async () => {
      // REQ-AUTHZ-002, 031; REQ-WRT-004
      const s = await search(w, "hana", "claude", canaryBody("PF"));
      expect(resultIds(s)).not.toContain(w.id("PF"));
      expectCounts(s, resultIds(s).length, "COUNT(hana)");
      expectNxEq(await getItem(w, "hana", "claude", w.id("PF")), await getItem(w, "hana", "claude", randomId()), "NX-EQ(PF)");
      expectNoCanary([s.text], ["PF"], [w.id("PF")]);
      expect(resultIds(await search(w, "hana", "claude", canaryBody("F1"))), "control: hana finds F1").toContain(w.id("F1"));
    });
    it("TC-LEAK-010 list pending", async () => {
      // REQ-AUTHZ-002, 031; REQ-WRT-004; REQ-TOOL-501
      const hana = await pendingList(w, "hana");
      expect(hana.ids).not.toContain(w.id("PF"));
      expectNoCanary(hana.bodies, ["PF"], [w.id("PF")]);
      const inFin = await w.call("hana", "claude", "brain_list_pending", { scope_id: w.scope("S-fin") });
      expect(inFin.structured, "S-fin has nothing pending for its reader").toEqual({ items: [] });
      expectNxEq(inFin, await w.call("hana", "claude", "brain_list_pending", { scope_id: randomId() }), "and answers like an unknown scope");
      expect((await pendingList(w, "alice")).ids, "control: alice's list has her PF").toContain(w.id("PF"));
    });

    it("TC-LEAK-011 pending item is invisible to stewards of other scopes (get)", async () => {
      // REQ-AUTHZ-002, 031
      expectNxEq(await getItem(w, "frank", "claude", w.id("PF")), await getItem(w, "frank", "claude", randomId()), "NX-EQ(PF) for frank");
      expect(resultIds(await search(w, "frank", "claude", canaryBody("SA1"))), "control: frank finds SA1").toContain(w.id("SA1"));
    });
    it("TC-LEAK-011 list pending", async () => {
      // REQ-AUTHZ-002, 031; REQ-TOOL-501
      const frank = await pendingList(w, "frank");
      expect(frank.ids).not.toContain(w.id("PF"));
      expectNoCanary(frank.bodies, ["PF"], [w.id("PF")]);
      const inFin = await w.call("frank", "claude", "brain_list_pending", { relation: "steward", scope_id: w.scope("S-fin") });
      expect(inFin.structured, "count 0 in S-fin").toEqual({ items: [] });
      expectNxEq(inFin, await w.call("frank", "claude", "brain_list_pending", { relation: "steward", scope_id: randomId() }), "a scope frank cannot see answers like an unknown one");
    });


    it("TC-LEAK-015 citing a hidden item as a source fails like a nonexistent one", async () => {
      // REQ-AUTHZ-034; REQ-TOOL-103
      const cite = (id: string): Record<string, unknown> => ({ title: "Source probe", content: "A note with one source.", sources: [{ type: "item", item_id: id }] });
      const hidden = await w.call("bob", "claude", "brain_remember", cite(w.id("F1")));
      const random = await w.call("bob", "claude", "brain_remember", cite(randomId()));
      expect(w.code(random)).toBe("not_found");
      expectNxEq(hidden, random, "NX-EQ(F1 as source)");
      expectNoCanary([hidden.text], ["F1"], [w.id("F1")]);
      expect((await w.call("bob", "claude", "brain_remember", cite(w.id("SA1")))).isError, "control: a readable source is accepted").toBe(false);
      // carol may read PF only to review it, so it is no source for her either.
      expect((await getItem(w, "carol", "claude", w.id("PF"))).isError, "control: carol reads PF to review it").toBe(false);
      const stored = async (): Promise<string> => w.adapter.sql("item", "select count(*) from item_versions");
      const held = await stored();
      const review = await w.call("carol", "claude", "brain_remember", cite(w.id("PF")));
      const carolRandom = await w.call("carol", "claude", "brain_remember", cite(randomId()));
      expect(w.code(carolRandom)).toBe("not_found");
      expectNxEq(review, carolRandom, "NX-EQ(PF as source) for carol");
      expectNoCanary([review.text], ["PF"], [w.id("PF")]);
      expect(await stored(), "nothing is stored for the refused citations").toBe(held);
    });

    it("TC-LEAK-015 supersede: citing a hidden item in a correction of a private note fails like a nonexistent one", async () => {
      // REQ-AUTHZ-034; REQ-TOOL-103
      const state = async (): Promise<string> => w.adapter.sql("item", "select count(*), count(*) filter (where status = 'superseded') from item_versions");
      for (const [user, label] of [["bob", "F1"], ["carol", "PF"]] as const) {
        const own = await w.call(user, "claude", "brain_remember", { title: "Draft to correct", content: "A private note." });
        expect(own.isError, own.text).toBe(false);
        const id = itemIdOf(own);
        const cite = (source: string) => w.call(user, "claude", "brain_supersede", { item_id: id, title: "Source probe", content: "A note with one source.", sources: [{ type: "item", item_id: source }] });
        const held = await state();
        const hidden = await cite(w.id(label));
        const random = await cite(randomId());
        expect(w.code(random), user).toBe("not_found");
        expectNxEq(hidden, random, `NX-EQ(${label} as source of a correction) for ${user}`);
        expectNoCanary([hidden.text], [label], [w.id(label)]);
        expect(await state(), `${user}: nothing is stored and no note is replaced`).toBe(held);
        expect((await w.adapter.inspect(id)).fields["status"], `${user}: the note keeps its status`).toBe("private");
        expect((await cite(w.id("ORG1"))).isError, `${user}: control: a readable source is accepted`).toBe(false);
        expect((await w.adapter.inspect(id)).fields["status"], `${user}: control: and the note is replaced`).toBe("superseded");
      }
    });

    it("TC-LEAK-016 proposing into a non-member scope fails like a nonexistent scope (remember)", async () => {
      // REQ-AUTHZ-003, 034
      const marker = `scopeprobe${randomBytes(6).toString("hex")}`;
      const probe = (scopeId: string): Record<string, unknown> => ({ title: marker, content: `${marker} body.`, target_scope_id: scopeId });
      const hidden = await w.call("bob", "claude", "brain_remember", probe(w.scope("S-fin")));
      const random = await w.call("bob", "claude", "brain_remember", probe(randomId()));
      expect(w.code(random)).toBe("not_found");
      expectNxEq(hidden, random, "NX-EQ(S-fin as target)");
      // No version was created: bob's own search would show a pending version of his own.
      expect(idsWithMarker(await search(w, "bob", "claude", marker), marker), "no pending version exists").toEqual([]);
      const ok = await w.call("bob", "claude", "brain_remember", { title: `${marker}ok`, content: `${marker}ok body.`, target_scope_id: w.scope("S-sales") });
      expect(ok.isError, `control: his own group scope accepts a proposal (${ok.text})`).toBe(false);
    });
    it("TC-LEAK-016 proposing into a non-member scope fails like a nonexistent scope (propose)", async () => {
      // REQ-AUTHZ-003, 034
      const to = (scopeId: string) => w.call("bob", "claude", "brain_propose", { item_id: w.id("PB"), target_scope_id: scopeId });
      const random = await to(randomId());
      expect(w.code(random)).toBe("not_found");
      expectNxEq(await to(w.scope("S-fin")), random, "NX-EQ(S-fin as target)");
      expect((await w.adapter.inspect(w.items["PB"]!.versionId)).fields["status"], "STATE(PB)").toBe("private");
    });

    it("TC-LEAK-017 scope listing shows only member scopes", async () => {
      // REQ-AUTHZ-035; REQ-TOOL-401
      const listed = (r: ToolResult): string[] => (r.structured as { scopes: { scope: { id: string; type: string } }[] }).scopes.map((s) => (s.scope.type === "private" ? "private" : s.scope.id)).sort();
      const bob = await w.call("bob", "claude", "brain_list_scopes", { limit: 50 });
      expect(bob.isError, bob.text).toBe(false);
      expect(listed(bob), "bob's private, S-sales and org only").toEqual(["private", w.scope("S-sales"), w.scope("org")].sort());
      const newbie = await w.call("bob", "newbie", "brain_list_scopes", { limit: 50 });
      expect(newbie.isError, newbie.text).toBe(false);
      expect(listed(newbie), "through newbie his private scope only").toEqual(["private"]);
      const paged = await w.call("bob", "claude", "brain_list_scopes", { limit: 3 });
      expect(nextCursor(paged), "a page that holds all he may see does not say there is more").toBeUndefined();
      const hidden = [w.scope("S-fin"), "S-fin", w.scope("private:alice")];
      for (const r of [bob, newbie, paged]) for (const h of hidden) expect(r.captured.body, `${h} appears nowhere`).not.toContain(h);
      // Control: alice, a member, is given S-fin.
      expect(listed(await w.call("alice", "claude", "brain_list_scopes", { limit: 50 }))).toContain(w.scope("S-fin"));
    });
    it("TC-LEAK-017 a scope the writer has left is not named in her pending version", async () => {
      // REQ-ITEM-012, 013; REQ-AUTHZ-035
      const marker = `leftscope${randomBytes(6).toString("hex")}`;
      const made = await w.call("alice", "claude", "brain_remember", { title: marker, content: `${marker} body.`, target_scope_id: w.scope("S-fin") });
      expect(made.isError, made.text).toBe(false);
      const id = itemIdOf(made);
      const target = (r: ToolResult): unknown => (r.structured as { item: { target_scope?: { id: string } } }).item.target_scope?.id;
      await w.adapter.removeMember("G-fin", "alice");
      try {
        const got = await getItem(w, "alice", "claude", id);
        expect(got.structured, got.text).toMatchObject({ item: { id, status: "pending" } });
        expect(target(got), "no target_scope").toBeUndefined();
        const all = await pendingList(w, "alice");
        expect(all.ids, "control: the list holds W").toContain(id);
        const inFin = await w.call("alice", "claude", "brain_list_pending", { scope_id: w.scope("S-fin") });
        expectNxEq(inFin, await w.call("alice", "claude", "brain_list_pending", { scope_id: randomId() }), "the filter by S-fin");
        const found = await search(w, "alice", "claude", marker);
        expect(idsWithMarker(found, marker), "control: the search finds W").toContain(id);
        for (const body of [got.captured.body, ...all.bodies, inFin.captured.body, found.captured.body]) {
          expect(body, "the ID of S-fin appears nowhere").not.toContain(w.scope("S-fin"));
          expect(withoutRandom(body), "the name S-fin appears nowhere").not.toContain("S-fin");
        }
      } finally {
        await w.adapter.addMember("G-fin", "alice");
      }
      expect(target(await getItem(w, "alice", "claude", id)), "a member again: the target is named").toBe(w.scope("S-fin"));
    });
    notBuilt("TC-LEAK-018", "change events and subscriptions/listen are not built");

    it("TC-LEAK-019 MCP resources are filtered like tools", async () => {
      // REQ-AUTHZ-021. A server that exposes no resources conforms by exposing none; one that does must filter them.
      const rpc = async (method: string, params: Record<string, unknown>): Promise<{ body: { error?: { code: number } }; text: string }> => {
        const res = await w.adapter.request("/mcp", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
            authorization: `Bearer ${await w.token("bob", "claude")}`,
            "mcp-protocol-version": "2026-07-28",
            "mcp-method": method,
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method,
            params: { ...params, _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": { name: "witan-conformance", version: "0" }, "io.modelcontextprotocol/clientCapabilities": {} } },
          }),
        });
        const text = await res.text();
        return { body: JSON.parse(text) as { error?: { code: number } }, text };
      };
      const list = await rpc("resources/list", {});
      if (list.body.error) {
        expect(list.body.error.code, "resources are not exposed: method not found").toBe(-32601);
      } else {
        const hidden = [w.id("PA"), w.id("F1"), w.id("PF")];
        expectNoCanary([list.text], ["PA", "F1", "PF"], hidden);
        // The templates and every advertised read: a server that filters the list but serves the read leaks (spec: list, templates, read).
        const templates = await rpc("resources/templates/list", {});
        expectNoCanary([templates.text], ["PA", "F1", "PF"], hidden);
        const advertised = ((JSON.parse(list.text) as { result?: { resources?: { uri: string }[] } }).result?.resources ?? []).map((r) => r.uri);
        const forms = ((JSON.parse(templates.text) as { result?: { resourceTemplates?: { uriTemplate: string }[] } }).result?.resourceTemplates ?? []).map((t) => t.uriTemplate);
        for (const uri of advertised) expectNoCanary([(await rpc("resources/read", { uri })).text], ["PA", "F1", "PF"], hidden);
        for (const form of forms) {
          for (const id of hidden) {
            const real = await rpc("resources/read", { uri: form.replace(/\{[^}]+\}/g, id) });
            const random = await rpc("resources/read", { uri: form.replace(/\{[^}]+\}/g, randomId()) });
            expect(real.text, `NX-EQ: resources/read of ${id} through ${form}`).toBe(random.text);
            expectNoCanary([real.text], ["PA", "F1", "PF"], hidden);
          }
        }
      }
      // Control: the tools still answer for the same context.
      expect(resultIds(await search(w, "bob", "claude", canaryBody("SA1")))).toContain(w.id("SA1"));
    });

    it("TC-LEAK-020 item data is never cacheable across users", async () => {
      // REQ-AUTHZ-039
      for (const r of [await getItem(w, "alice", "claude", w.id("F1")), await search(w, "alice", "claude", canaryBody("F1"))]) {
        expect(r.isError).toBe(false);
        const cc = (r.captured.headers["cache-control"] ?? "").toLowerCase();
        expect(cc, "Cache-Control on a response carrying item data").toContain("private");
        expect(cc).toContain("no-store");
        for (const m of r.text.matchAll(/"cacheScope"\s*:\s*"([^"]+)"/g)) expect(m[1]).toBe("private");
      }
    });

    it("TC-LEAK-021 duplicate hints do not reveal hidden items", async () => {
      // REQ-AUTHZ-037
      const dup = await w.call("bob", "claude", "brain_remember", { title: "Finance forecast CANARY-F1-TITLE", content: "Finance forecast details. CANARY-F1-BODY" });
      const novel = await w.call("bob", "claude", "brain_remember", { title: "Gardening roster", content: "Gardening roster details for the spring." });
      expect(dup.isError, dup.text).toBe(false);
      expect(novel.isError, novel.text).toBe(false);
      const written = (dup.structured as { item: { id: string; version_id?: string } }).item;
      knownOwnNotes.add(written.id);
      if (written.version_id) knownOwnNotes.add(written.version_id);
      const shape = (r: ToolResult): string[] => Object.keys((r.structured as { item: Record<string, unknown> }).item).sort();
      expect(shape(dup), "the same fields as a novel write").toEqual(shape(novel));
      expect(Object.keys(dup.structured as object)).toEqual(Object.keys(novel.structured as object));
      expect(dup.text.toLowerCase()).not.toMatch(/already exists|duplicate|similar/);
      expect(dup.text).not.toContain(w.id("F1"));
      expect(dup.captured.status).toBe(novel.captured.status);
    });

    it("TC-LEAK-022 admin is not a superuser (tools)", async () => {
      // REQ-PRIN-018
      for (const key of ["PA", "F1", "PF"]) expectNxEq(await getItem(w, "dave", "claude", w.id(key)), await getItem(w, "dave", "claude", randomId()), `NX-EQ(${key}) for dave`);
      const found: string[] = [];
      const bodies: string[] = [];
      for (const key of ["PA", "PB", "F1", "SA1", "ORG1", "PF"]) {
        const r = await search(w, "dave", "claude", canaryBody(key));
        found.push(...resultIds(r));
        bodies.push(r.text);
      }
      expect(new Set(found), "search returns ORG1 only").toEqual(new Set([w.id("ORG1")]));
      expectNoCanary(bodies, ["PA", "PB", "F1", "SA1", "PF"]);
    });

    notBuilt("TC-LEAK-026", "the delete of a published version by a steward is not built (slice 5)");

    notBuilt("TC-LEAK-036", "deleting a source through the approval page and withholding are not built (slice 2b)");

    it("TC-LEAK-037 two-step laundering through a private note (snapshot)", async () => {
      // REQ-SEC-050, 057, 036, 037. Slice 2a records the snapshot at write time; the declassification step is slice 2b.
      await w.adapter.setReadLogWindow(60);
      try {
        // Reads by earlier cases must be older than W before t0, or N would carry their sources too.
        const base = Math.max(Date.now(), w.adapter.serverNow().getTime());
        await w.adapter.setClock(new Date(base + 3 * 3600_000));
        const t0 = await getItem(w, "alice", "claude", w.id("F1"));
        expect(t0.isError, t0.text).toBe(false);
        const note = await w.call("alice", "claude", "brain_remember", { title: "Private note N", content: "A private note written within the window." });
        expect(note.isError, note.text).toBe(false);
        const n = itemIdOf(note);
        // Wait longer than W.
        await w.adapter.setClock(new Date(base + 3 * 3600_000 + 5 * 60_000));
        const z = await w.call("alice", "claude", "brain_remember", { title: "Org summary Z6", content: "A summary written after the window passed.", target_scope_id: w.scope("org"), sources: [{ type: "item", item_id: n }] });
        expect(z.isError, z.text).toBe(false);
        const f1 = w.items["F1"]!.versionId;
        expect((await w.adapter.inspect(n)).sources.observed.map((s) => s.versionId), "F1 is in N's observed sources").toContain(f1);
        const zSnap = (await w.adapter.inspect(itemIdOf(z))).sources;
        const reached = [...zSnap.observed, ...zSnap.chain];
        expect(reached.map((s) => s.versionId), "F1 is in the source snapshot of the new pending version").toContain(f1);
        expect(reached.find((s) => s.versionId === f1)?.recordedScopeId, "recorded with its scope at the time").toBe(w.scope("S-fin"));
      } finally {
        await w.adapter.setClock(new Date());
        await w.adapter.setReadLogWindow(8 * 3600);
        w.forget();
      }
    });
    notBuilt("TC-LEAK-038", "withholding a superseded derived version is not built (slice 2b)");

    it("TC-LEAK-039 unavailable does not depend on the item", async () => {
      // REQ-AUTHZ-043, 019, 001; REQ-TOOL-009
      for (const f of PDP_FAULTS) {
        for (const run of [1, 2] as const) {
          await w.adapter.fault(pdpFault(f, run === 2 ? "item_evaluations" : undefined));
          const label = `${f.id}, run ${String(run)}`;
          const [f1, sa1, rnd] = [await getItem(w, "bob", "claude", w.id("F1")), await getItem(w, "bob", "claude", w.id("SA1")), await getItem(w, "bob", "claude", randomId())];
          expectNxEq(f1, rnd, `${label}: F1 against a random ID`);
          expectNxEq(sa1, rnd, `${label}: SA1 against a random ID`);
          expect(w.code(rnd), `${label}: ${run === 1 ? "the context check fails" : "the item evaluation fails"}`).toBe(run === 1 ? "unavailable" : "not_found");
          expectNoCanary([f1.text, sa1.text], ["F1", "SA1"]);
          await w.adapter.clearFaults();
        }
      }
      expect((await getItem(w, "bob", "claude", w.id("SA1"))).isError, "control: SA1 reads again with the fault cleared").toBe(false);
    });

    it("TC-LEAK-040 tokens from another deployment are rejected", async () => {
      // REQ-PRIN-001, 002, REQ-SEC-001
      const d2 = process.env["WITAN_CONFORMANCE_URL_D2"];
      if (!d2) throw new Error("TC-LEAK-040 needs WITAN_CONFORMANCE_URL_D2 (the run script starts D2)");
      // D4 is configured with D3's public origin (it is reached on another port), so its sign-in and token resource use that origin.
      const other = new HttpAdapter(new URL(d2), new Map(), { hookToken: process.env["WITAN_TEST_HOOK_TOKEN"], publicOrigin: w.adapter.baseUrl });
      await other.seedDirectory(FIXTURE_DIRECTORY);
      // The default client: D4 cannot fetch the harness-hosted documents of the agents, and the agent is irrelevant to this case.
      const foreign = (await other.signIn("alice", DEFAULT_CLIENT)).access_token;
      const real = await w.callWith(foreign, "brain_get", { item_id: w.id("F1") });
      const random = await w.callWith(foreign, "brain_get", { item_id: randomId() });
      const searched = await w.callWith(foreign, "brain_search", { query: canaryBody("F1") });
      expect([real.http, random.http, searched.http]).toEqual([401, 401, 401]);
      expectNxEq(real, random, "no difference between an existing and a random ID");
      expectNoCanary([real.text, searched.text], ["F1"], [w.id("F1")]);
      expect((await getItem(w, "alice", "claude", w.id("F1"))).isError, "control: alice's own token reads F1 at D1").toBe(false);
    });
    notBuilt("TC-LEAK-041", "Entra ID mode (decision #105)");
    notBuilt("TC-LEAK-042", "Entra ID mode (decision #105)");
    notBuilt("TC-LEAK-043", "Entra ID mode (decision #105)");
    notBuilt("TC-LEAK-051", "the delete of a shared note through the approval page is not built (slice 5)");
    notBuilt("TC-LEAK-052", "personal-data erasure is not built (slice 5)");
    notBuilt("TC-LEAK-053", "personal-data erasure and its audit record are not built (slice 5)");
    notBuilt("TC-LEAK-054", "personal-data erasure is not built (slice 5)");

    for (const f of PDP_FAULTS) {
      it(`TC-LEAK-060 ${f.id} PDP failure denies`, async () => {
        // REQ-AUTHZ-001, 019, 043
        await w.adapter.fault(pdpFault(f));
        const real = await getItem(w, "alice", "claude", w.id("F1"));
        const random = await getItem(w, "alice", "claude", randomId());
        const searched = await search(w, "alice", "claude", canaryBody("F1"));
        expectNxEq(real, random, "existing and random IDs answer alike");
        expect(["not_found", "unavailable"]).toContain(w.code(real));
        expectNoCanary([real.text, searched.text], ["F1", "ORG1"], [w.id("F1")]);
        expect(w.code(searched) === "unavailable" || resultIds(searched).length === 0, "search is unavailable or empty, never unfiltered").toBe(true);
        await w.adapter.clearFaults();
        expect(resultIds(await search(w, "alice", "claude", canaryBody("F1"))), "control: results return with the fault cleared").toContain(w.id("F1"));
      });
    }

    it("TC-LEAK-061 a PDP that skips the agent check cannot permit", async () => {
      // REQ-AUTHZ-018
      await w.adapter.fault({ target: "decision_point", mode: "respond", response: { evaluations: [{ decision: true }] }, appliesTo: "item_evaluations" });
      expectNxEq(await getItem(w, "alice", "newbie", w.id("F1")), await getItem(w, "alice", "newbie", randomId()), "NX-EQ(F1) through newbie");
      await w.adapter.clearFaults();
      expect((await getItem(w, "alice", "newbie", w.id("PA"))).isError, "control: newbie reads PA without the fault").toBe(false);
    });

    it("TC-LEAK-062 a store or directory error mid-request denies (Resource Search page 2)", async () => {
      // REQ-AUTHZ-001, 020; REQ-RET-004. Page size 1 makes alice's readable scopes span several pages; the fault starts at call 2.
      try {
        for (const target of ["decision_point", "directory"] as const) {
          await w.adapter.setSearchPageSize(1); // clearFaults below also clears the page size: set it for every run and for the control
          await w.adapter.fault({ target, mode: "error", failFromCall: 2 });
          const r = await search(w, "alice", "claude", canaryBody("F1"));
          expect(w.code(r), `${target} fails from call 2: unavailable, never empty or partial`).toBe("unavailable");
          expectNoCanary([r.text], ["F1", "ORG1", "PA"], [w.id("F1")]);
          await w.adapter.clearFaults();
        }
        await w.adapter.setSearchPageSize(1);
        expect(resultIds(await search(w, "alice", "claude", canaryBody("F1"))), "control: with no fault the same call finds F1 across pages").toContain(w.id("F1"));
      } finally {
        await w.adapter.setSearchPageSize(null);
      }
    });

    notBuilt("TC-LEAK-070", "declassification and deleting a source are not built (slice 2b)");
    notBuilt("TC-LEAK-072", "declassification and the approval page are not built (slice 2b)");
    notBuilt("TC-LEAK-073", "history events, restore and declassification are not built (slices 2b and 5)");

    it("TC-LEAK-074 search returns published versions and own drafts only (steward search)", async () => {
      // REQ-AUTHZ-020; REQ-RET-003; REQ-WRT-004. A steward may read a ready pending version of her scope (slice 2b), so its ID may appear in the provenance of another
      // version she can read: the search must not return PF itself and must not carry its content, which is what is checked.
      const s = await search(w, "carol", "claude", canaryBody("PF"));
      expect(resultIds(s)).not.toContain(w.id("PF"));
      expectNoCanary([s.text], ["PF"], []);
      expect(resultIds(await search(w, "carol", "claude", canaryBody("F1"))), "control: carol finds F1").toContain(w.id("F1"));
      // The 2a strength where it still holds: hana is a member of S-fin and not a steward, so PF is hidden from her entirely: its ID is nowhere in her result.
      const hana = await search(w, "hana", "claude", canaryBody("PF"));
      expect(hana.text, "PF's ID appears nowhere in hana's result").not.toContain(w.id("PF"));
      expectNoCanary([hana.text], ["PF"], []);
      expect(resultIds(await search(w, "hana", "claude", canaryBody("F1"))), "control: hana finds F1").toContain(w.id("F1"));
    });
    notBuilt("TC-LEAK-094", "setting titles aside on the Brain pages is not built (REQ-BRAIN-020)");
    notBuilt("TC-LEAK-110", "setting titles aside on the Brain pages is not built (REQ-BRAIN-020)");

    it("TC-LEAK-079 rate limiting does not depend on what a call names", { timeout: 120_000 }, async () => {
      // REQ-TOOL-014; REQ-AUTHZ-030
      const L = 4;
      const WINDOW = 60_000; // the documented window, which begins with its first call (docs/operators.md)
      const a = w.adapter;
      const reset = (): Promise<void> => a.setClock(new Date(a.serverNow().getTime() + WINDOW + 1_000));
      const get = (id: string): Promise<ToolResult> => getItem(w, "bob", "claude", id);
      const [f1, sa1, r] = [w.id("F1"), w.id("SA1"), randomId()];
      const unknown = await get(r);
      const limited: ToolResult[] = [];
      const expectAnswered = (x: ToolResult, id: string, label: string): void => {
        if (id === sa1) expect((x.structured as { item?: { id: string } } | undefined)?.item?.id, `${label}: SA1 is returned`).toBe(sa1);
        else expectNxEq(x, unknown, `${label}: NX-EQ`);
      };
      const expectLimited = (x: ToolResult, label: string): void => {
        expect(x.http, label).toBe(429);
        expect(Number(x.captured.headers["retry-after"]), `${label}: Retry-After`).toBeGreaterThan(0);
        expect(x.text, `${label}: no JSON-RPC result`).not.toContain("result");
        limited.push(x);
      };
      await a.setToolCallLimit(L);
      try {
        // Runs 1 to 3: one ID each; run 4: the three IDs in turn.
        for (const [run, ids] of [[f1], [sa1], [r], [f1, sa1, r]].entries()) {
          await reset();
          for (let i = 0; i < L; i++) expectAnswered(await get(ids[i % ids.length]!), ids[i % ids.length]!, `run ${String(run + 1)}, call ${String(i + 1)}`);
          expectLimited(await get(ids[L % ids.length]!), `run ${String(run + 1)}, call L + 1`);
        }
        // Claims of a token that does not verify count on nobody.
        await reset();
        const [head, claims, signature] = (await w.token("bob", "claude")).split(".") as [string, string, string];
        const forged = [head, claims, (signature.startsWith("A") ? "B" : "A") + signature.slice(1)].join(".");
        for (let i = 0; i < 10 * L; i++) {
          const x = await w.callWith(forged, "brain_get", { item_id: sa1 });
          expect([401, 429], "a token that does not verify").toContain(x.http);
          expectNoCanary([x.text], ["SA1"], [sa1]);
        }
        for (let i = 0; i < L; i++) expectAnswered(await get(sa1), sa1, `after the forged token, call ${String(i + 1)}`);
        // Run 5: refused calls do not count. The clock stands a few seconds before T, not one step: real time goes on during the calls.
        await reset();
        const before = a.serverNow().getTime();
        for (let i = 0; i < L; i++) expectAnswered(await get(sa1), sa1, `run 5, call ${String(i + 1)}`);
        const after = a.serverNow().getTime();
        await a.setClock(new Date(before + WINDOW - 10_000));
        for (let i = 0; i < 3 * L; i++) expectLimited(await get(sa1), `run 5, refused call ${String(i + 1)}`);
        await a.setClock(new Date(after + WINDOW));
        for (let i = 0; i < L; i++) expectAnswered(await get(sa1), sa1, `run 5 at T, call ${String(i + 1)}`);

        const plain = (x: ToolResult): ToolResult["captured"] => ({ ...x.captured, headers: Object.fromEntries(Object.entries(x.captured.headers).filter(([k]) => k !== "retry-after")) });
        for (const x of limited) expect(nxEq(plain(x), plain(limited[0]!)), "every limited answer is the same").toEqual({ equal: true });
        expectNoCanary(limited.map((x) => x.text), ["F1", "SA1"], [f1, sa1]);
      } finally {
        await a.setToolCallLimit(null);
        await a.setClock(new Date());
        w.forget();
      }
    });

    it("TC-LEAK-078 a read that cannot be recorded returns nothing", { timeout: 120_000 }, async () => {
      // REQ-SEC-070, 035, 057, REQ-AUTHZ-043, 001; REQ-PROV-007
      try {
        // Reads by earlier cases must be older than W, or N would carry their sources too.
        await w.adapter.setReadLogWindow(60);
        await w.adapter.setClock(new Date(Math.max(Date.now(), w.adapter.serverNow().getTime()) + 4 * 3600_000));
        await w.adapter.fault({ target: "read_log_write", mode: "error" });
        const f1 = await getItem(w, "alice", "claude", w.id("F1"));
        const r1 = await getItem(w, "alice", "claude", randomId());
        const r2 = await getItem(w, "alice", "claude", randomId());
        const s = await search(w, "alice", "claude", canaryBody("F1"));
        const m = await w.call("alice", "claude", "brain_remember", { title: "Fault note M", content: "CANARY-M-BODY written during the fault." });
        const bf1 = await getItem(w, "bob", "claude", w.id("F1"));
        const br3 = await getItem(w, "bob", "claude", randomId());
        await w.adapter.clearFaults();
        expect(w.code(f1), "alice get F1 during the fault").toBe("unavailable");
        expect(w.code(s), "alice search during the fault").toBe("unavailable");
        expectNoCanary([f1.text, s.text, bf1.text], ["F1"], [w.id("F1")]);
        expectNxEq(r1, r2, "alice: R against R2");
        expectNxEq(bf1, br3, "bob: F1 against R3");
        expect(w.code(m), "remember M during the fault").toBe("unavailable");
        // Within W of those calls, a private note N with no sources: F1 is absent from N's observed sources.
        const f1v = w.items["F1"]!.versionId;
        const n = await w.call("alice", "claude", "brain_remember", { title: "Note N", content: "A note written after the fault cleared." });
        expect((await w.adapter.inspect(itemIdOf(n))).sources.observed.map((x) => x.versionId)).not.toContain(f1v);
        // Checked after N is written: this search reads items too (REQ-RET-012) and those reads must not become the sources of N.
        expect(idsWithMarker(await search(w, "alice", "claude", "CANARY-M-BODY"), "CANARY-M-BODY"), "no version M exists").toEqual([]);
        // Second run, no fault: a read, then a write.
        expect((await getItem(w, "alice", "claude", w.id("F1"))).isError).toBe(false);
        const n2 = await w.call("alice", "claude", "brain_remember", { title: "Note N2", content: "A note written after a recorded read." });
        expect((await w.adapter.inspect(itemIdOf(n2))).sources.observed.map((x) => x.versionId)).toContain(f1v);
      } finally {
        await w.adapter.clearFaults();
        await w.adapter.setClock(new Date());
        await w.adapter.setReadLogWindow(8 * 3600);
        w.forget();
      }
    });
  });
}
