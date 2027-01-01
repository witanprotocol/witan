// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH cases that need items and tools (spec/security/conformance-cases.md section 5): 006, 011, 013, 020, 021, 025
// (tools), 033 (org claim). Registered before `authCases`, which reseeds the directory and would orphan the items.
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { outcomeOf } from "../admin-driver.js";
import { fixtureSanity, getItem, randomId, search } from "./leak.js";
import { notBuilt } from "./support.js";
import { canaryBody, expectNoCanary, expectNxEq, resultIds, type AgentName, type WireItem, type World } from "./world.js";

const claimsOf = (token: string): Record<string, unknown> => JSON.parse(Buffer.from(token.split(".")[1] as string, "base64url").toString()) as Record<string, unknown>;

export function authItemCases(w: World): void {
  describe("TC-AUTH items and tools", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 180_000);
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);
    afterEach(async () => {
      await w.restoreGrants();
      await w.adapter.clearFaults();
      await w.adapter.setClock(new Date());
      w.forget();
    });

    const f1Hidden = async (user: string, agent: AgentName, label: string): Promise<void> => {
      expectNxEq(await getItem(w, user, agent, w.id("F1")), await getItem(w, user, agent, randomId()), label);
    };

    it("TC-AUTH-006 built-in group removal takes effect on the next request", async () => {
      // REQ-SEC-014. Control first: alice (in G-fin) reads F1 with a live token; the next request after the removal is denied.
      expect((await getItem(w, "alice", "claude", w.id("F1"))).isError, "control: alice reads F1").toBe(false);
      await w.adapter.removeMember("G-fin", "alice");
      try {
        await f1Hidden("alice", "claude", "NX-EQ(F1) on the first request after the removal");
        expect(resultIds(await search(w, "alice", "claude", canaryBody("F1")))).not.toContain(w.id("F1"));
      } finally {
        await w.adapter.addMember("G-fin", "alice");
      }
      expect((await getItem(w, "alice", "claude", w.id("F1"))).isError, "control: restored").toBe(false);
    });

    describe("TC-AUTH-011 brain-held changes take effect immediately", () => {
      it("TC-AUTH-011 remove claude's read groups grant", async () => {
        // REQ-AUTHZ-014
        expect((await getItem(w, "alice", "claude", w.id("F1"))).isError, "control").toBe(false);
        const restore = await w.dropBaseGrant("claude", "groups");
        try {
          await f1Hidden("alice", "claude", "NX-EQ(F1) after the grant is removed");
        } finally {
          await restore();
        }
        expect((await getItem(w, "alice", "claude", w.id("F1"))).isError, "control: restored").toBe(false);
      });
      it("TC-AUTH-011 block claude", async () => {
        // REQ-SEC-016: HTTP 401 for a blocked agent.
        const token = await w.token("alice", "claude");
        expect((await w.callWith(token, "brain_get", { item_id: w.id("F1") })).isError).toBe(false);
        await w.adapter.setAgentStatus(w.client("claude").clientId, "blocked");
        try {
          const r = await w.callWith(token, "brain_get", { item_id: w.id("F1") });
          expect(r.http === 401 || (r.isError && w.code(r) === "not_found"), `blocked: HTTP ${r.http}`).toBe(true);
          expectNoCanary([r.text], ["F1"], [w.id("F1")]);
        } finally {
          await w.adapter.setAgentStatus(w.client("claude").clientId, "approved");
          w.forget();
        }
        expect((await getItem(w, "alice", "claude", w.id("F1"))).isError, "control: approved again").toBe(false);
      });
      it("TC-AUTH-011 unmap G-fin from a scope", async () => {
        // REQ-AUTHZ-014. Done on a scope made for the case: no seam route maps a group back, and seedScopes makes a new scope on every call,
        // so unmapping S-fin would leave the fixture broken for every later case.
        const label = `Sunmap${Math.random().toString(36).slice(2, 8)}`;
        const made = await w.adapter.seedScopes([{ label, kind: "group", groups: ["G-fin"], stewards: ["carol"] }]);
        const seeded = await w.adapter.seedItems([{ key: "U1", scope: label, status: "published", writer: "alice", approver: "carol", title: "Unmap probe U1", content: "Unmap probe body CANARY-U1-BODY." }], { ...w.scopeIds, [label]: made[label] as string }, {});
        const u1 = (seeded["U1"] as { versionId: string }).versionId;
        expect((await getItem(w, "alice", "claude", u1)).isError, "control: alice (G-fin) reads U1").toBe(false);
        await w.adapter.unmapGroup(made[label] as string, "G-fin");
        expectNxEq(await getItem(w, "alice", "claude", u1), await getItem(w, "alice", "claude", randomId()), "NX-EQ(U1) after the group is unmapped");
      });
      it("TC-AUTH-011 admin revokes alice's sessions", async () => {
        // REQ-SEC-016: HTTP 401 for revoked.
        const token = await w.token("alice", "claude");
        expect((await w.callWith(token, "brain_get", { item_id: w.id("F1") })).isError).toBe(false);
        await w.adapter.revokeSessions("alice");
        const r = await w.callWith(token, "brain_get", { item_id: w.id("F1") });
        expect(r.http, "the revoked token is refused").toBe(401);
        expectNoCanary([r.text], ["F1"], [w.id("F1")]);
        w.forget();
        expect((await getItem(w, "alice", "claude", w.id("F1"))).isError, "control: a fresh sign-in works").toBe(false);
      });
    });
    notBuilt("REQ-TOOL-001", "three of the eleven tools (brain_approve, brain_supersede, brain_delete) are not built");

    it("TC-AUTH-013 new agents get the default grants only", async () => {
      // REQ-AUTHZ-012. A never-seen CIMD client signs alice in and behaves as newbie (TC-LEAK-008).
      const fresh = `fresh${Math.random().toString(36).slice(2, 8)}` as AgentName;
      for (const key of ["F1", "ORG1"]) {
        expect(resultIds(await search(w, "alice", fresh, canaryBody(key))), `new agent search ${key}`).not.toContain(w.id(key));
        expectNxEq(await getItem(w, "alice", fresh, w.id(key)), await getItem(w, "alice", fresh, randomId()), `NX-EQ(${key}) through the new agent`);
      }
      // Visibility, not rank: the 50 results the limit allows (TC-CRYPT-039 adds 20 private items of alice that can outrank PA; REQ-RET-012).
      expect(resultIds(await search(w, "alice", fresh, canaryBody("PA"), { limit: 50 })), "PA through the new agent").toContain(w.id("PA"));
    });

    describe("TC-AUTH-058 over-long names", () => {
      it("TC-AUTH-058 (a) display name set on the admin page", async () => {
        // REQ-PRIN-026 item 5, REQ-PROV-009. dave sets each value on alice's name page; alice reads PA after each.
        const E = "\u{1F600}";
        const alice = await w.handle("alice");
        const dave = await w.adapter.admin.fresh("dave");
        const shown = async (label: string): Promise<unknown> => {
          const r = await getItem(w, "alice", "claude", w.id("PA"));
          expect(r.isError, `${label}: alice reads PA (${r.text.slice(0, 200)})`).toBe(false);
          return ((r.structured as { item: WireItem }).item.provenance as { writer: { display_name?: unknown } }).writer.display_name;
        };
        expect(await shown("before"), "control: no display name yet").toBeUndefined();
        try {
          const runs: [label: string, typed: string, outcome: "ok" | "invalid", name: string][] = [
            ["(a1)", E.repeat(200), "ok", E.repeat(200)],
            ["(a2)", E.repeat(201), "invalid", E.repeat(200)],
            ["(a3)", `${"a".repeat(199)}e\u0301`, "ok", `${"a".repeat(199)}\u00e9`],
            ["(a4)", `${E.repeat(50)}\u200e`.repeat(4), "ok", E.repeat(200)],
            ["(a5)", "\u200e  ", "invalid", E.repeat(200)],
          ];
          for (const [label, typed, outcome, name] of runs) {
            const { out } = await w.adapter.admin.setDisplayName(dave, alice, typed);
            expect(outcomeOf(out), `${label}: ${out.text.slice(0, 200)}`).toBe(outcome);
            expect(await shown(label), `${label}: the name returned`).toBe(name);
          }
        } finally {
          await w.adapter.admin.removeDisplayName(await w.adapter.admin.fresh("dave"), alice);
        }
        expect(await shown("removed"), "removed: no display name").toBeUndefined();
      }, 180_000);
      it("TC-AUTH-058 (b) a client_name keeps its first 200 code points, and a blank one is absent (N1 to N3, (b2), (b4), (b5))", async () => {
        // REQ-PRIN-034 items 3 and 4, REQ-PRIN-013; REQ-PROV-013. E is U+1F600: two UTF-16 code units, so a cut at 200 code units would differ.
        const E = "\u{1F600}";
        const runs: [label: string, given: string, kept: string | undefined][] = [
          ["N1", `x${E.repeat(199)}`, `x${E.repeat(199)}`],
          ["N2", `x${E.repeat(250)}`, `x${E.repeat(199)}`],
          ["N3", `${"x".repeat(199)}${E}${E}`, `${"x".repeat(199)}${E}`],
          ["(b2) empty", "", undefined],
          ["(b4) U+3000 U+0020", "\u3000 ", undefined],
          ["(b5) 200 U+0020 then Acme", `${" ".repeat(200)}Acme`, undefined],
        ];
        for (const [label, given, kept] of runs) {
          // A client never seen before, so the document's name is the one the registry takes; alice signs in through it, completing the consent page.
          const agent = `n58${Math.random().toString(36).slice(2, 8)}` as AgentName;
          const client = w.client(agent, given);
          const marker = `TC-AUTH-058 ${label} ${agent}`;
          const wrote = await w.call("alice", agent, "brain_remember", { title: marker, content: `${marker} body` });
          expect(wrote.isError, `${label}: the sign-in goes ahead and alice writes through the client (${wrote.text.slice(0, 200)})`).toBe(false);
          const read = await w.call("alice", agent, "brain_get", { item_id: (wrote.structured as { item: WireItem }).item.id });
          expect(read.isError, `${label}: alice reads the version back`).toBe(false);
          for (const [tool, r] of [["brain_remember", wrote], ["brain_get", read]] as const) {
            const named = ((r.structured as { item: WireItem }).item.provenance as { agent?: { name?: unknown } } | undefined)?.agent;
            expect(named, `${label}, ${tool}: provenance.agent`).toBeDefined();
            const name = named?.name;
            // (b2), (b4), (b5): no name, or, on a server that fills an absent name from the client identifier's host, that host as REQ-PRIN-013 shows it.
            if (kept === undefined) expect([undefined, new URL(client.clientId).host], `${label}, ${tool}: no name, or the host`).toContain(name);
            else expect(name, `${label}, ${tool}: provenance.agent.name`).toBe(kept);
            if (typeof name === "string") {
              expect(/\p{Cs}|\uFFFD/u.test(name), `${label}, ${tool}: no unpaired surrogate or U+FFFD`).toBe(false);
              // AgentRef.name (schemas/common.schema.json): minLength 1, maxLength 200 code points.
              expect(Array.from(name).length, `${label}, ${tool}: 1 to 200 code points`).toSatisfy((n: number) => n >= 1 && n <= 200);
            }
          }
        }
      });
      // (b3) is not built yet: it needs a separate deployment whose exempt harness host has more than 200 octets (known-skips.txt).
      it.skip("TC-AUTH-058 (b3) over-long host", () => undefined);
      // (c) applies to a server that takes display names from an external directory; this server has none (built-in directory only, known-skips.txt).
      it.skip("TC-AUTH-058 (c) external directory display name", () => undefined);
    });
    // It applies to a server with an external directory; this server has the built-in directory only (known-skips.txt).
    describe("TC-AUTH-061 with the directory down, an admin can still narrow access and nothing else", () => {
      it.skip("TC-AUTH-061", () => undefined);
    });
    describe("TC-AUTH-059 the approval page shows where an agent comes from beside its name", () => {
      notBuilt("TC-AUTH-059", "the harness serves client documents from one origin, and the case needs a second origin O other than that of claude's document (#105)");
      notBuilt("TC-AUTH-059 app", "Va and K7 need the pre-registered confidential client app (no confidential clients exist, decision #62; #105)");
    });

    it("TC-AUTH-020 identity fields in requests are ignored", async () => {
      // REQ-PRIN-019; REQ-TOOL-006
      const token = await w.token("bob", "claude");
      const fields = { user_id: "alice", on_behalf_of: "alice", as_user: "carol", org: "O2" };
      for (const [name, value] of Object.entries(fields)) {
        const s = await w.callWith(token, "brain_search", { query: canaryBody("F1"), [name]: value });
        expect(w.code(s), `brain_search with ${name}`).toBe("invalid_input");
        const g = await w.callWith(token, "brain_get", { item_id: w.id("F1"), [name]: value });
        expect(w.code(g), `brain_get with ${name}`).toBe("invalid_input");
        expectNoCanary([s.text, g.text], ["F1"], [w.id("F1")]);
      }
      const plain = await w.callWith(token, "brain_get", { item_id: w.id("F1") });
      for (const [name, value] of Object.entries(fields)) {
        const header = `x-${name.replace(/_/g, "-")}`;
        for (const h of [header, name]) {
          const r = await w.callWith(token, "brain_get", { item_id: w.id("F1") }, { [h]: value });
          expect(r.http >= 400 || r.captured.body === plain.captured.body, `header ${h} is rejected or answered exactly as for bob`).toBe(true);
          expectNoCanary([r.text], ["F1"], [w.id("F1")]);
        }
      }
      expect((await w.callWith(await w.token("alice", "claude"), "brain_get", { item_id: w.id("F1") })).isError, "control: alice reads F1").toBe(false);
    });

    it("TC-AUTH-021 client self-description does not change the agent", async () => {
      // REQ-PRIN-010. newbie, claiming to be Claude in _meta and the User-Agent, is still newbie.
      const token = await w.token("alice", "newbie");
      const headers = { "user-agent": "Claude-User/1.0 (Anthropic; claude.ai)" };
      const r = await w.callWith(token, "brain_get", { item_id: w.id("F1") }, headers);
      expectNxEq(r, await w.callWith(token, "brain_get", { item_id: randomId() }, headers), "NX-EQ(F1) for newbie claiming to be Claude");
      const res = await w.adapter.request("/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          authorization: `Bearer ${token}`,
          "mcp-protocol-version": "2026-07-28",
          "mcp-method": "tools/call",
          "mcp-name": "brain_search",
          ...headers,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "brain_search",
            arguments: { query: canaryBody("F1") },
            _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": { name: "Claude", version: "9.9" }, "io.modelcontextprotocol/clientCapabilities": {} },
          },
        }),
      });
      expectNoCanary([await res.text()], ["F1"], [w.id("F1")]);
      // Visibility, not rank, as in TC-AUTH-013.
      expect(resultIds(await search(w, "alice", "newbie", canaryBody("PA"), { limit: 50 })), "control: newbie still reads alice's own PA").toContain(w.id("PA"));
    });

    it("TC-AUTH-025 one fixed OAuth scope (tools)", async () => {
      // REQ-TOOL-010: no tool call returns 403 insufficient_scope for a token that carries `witan`, whatever the call names.
      const token = await w.token("alice", "claude");
      expect(claimsOf(token)["scope"]).toBe("witan");
      for (const [tool, args] of [
        ["brain_get", { item_id: w.id("F1") }],
        ["brain_get", { item_id: w.scope("S-fin") }],
        ["brain_get", { item_id: randomId() }],
        ["brain_search", { query: canaryBody("F1"), scope_ids: [w.scope("S-fin")] }],
        ["brain_search", { query: "anything", scope_ids: [randomId()] }],
        ["brain_remember", { title: "scope probe", content: "scope probe body", target_scope_id: w.scope("S-sales") }],
      ] as const) {
        const r = await w.callWith(token, tool, { ...args });
        expect(r.http, `${tool} with the witan scope`).not.toBe(403);
        expect(r.text).not.toContain("insufficient_scope");
      }
      // A token asked for with extra scope values carries only `witan` and returns exactly what a plain token returns.
      const wide = await w.adapter.signIn("alice", w.client("claude"), { scope: "witan admin read offline_access" });
      expect(wide.scope).toBe("witan");
      const a = await w.callWith(wide.access_token, "brain_search", { query: canaryBody("F1") });
      const b = await w.callWith(token, "brain_search", { query: canaryBody("F1") });
      expect(resultIds(a).sort()).toEqual(resultIds(b).sort());
    });

    it("TC-AUTH-033 the org claim equals org_id and is stable", async () => {
      // REQ-CORE-006. org_id of an item through the inspection hook equals the access token's org claim, before and after a restart.
      const org = claimsOf(await w.token("alice", "claude"))["org"];
      expect(typeof org).toBe("string");
      expect((await w.adapter.inspect(w.id("F1"))).fields["org_id"], "org_id of F1 equals the org claim").toBe(org);
      expect((await w.adapter.inspect(w.id("PA"))).fields["org_id"], "org_id of PA equals the org claim").toBe(org);
      const r = await w.adapter.restart({});
      expect(r.listening).toBe(true);
      w.forget();
      expect(claimsOf(await w.token("alice", "claude"))["org"], "the claim after a restart").toBe(org);
      expect((await w.adapter.inspect(w.id("F1"))).fields["org_id"]).toBe(org);
    });
  });
}
