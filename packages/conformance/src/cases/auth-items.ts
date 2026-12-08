// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH cases that need items and tools (spec/security/conformance-cases.md section 5): 006, 011, 013, 020, 021, 025
// (tools), 033 (org claim). Registered before `authCases`, which reseeds the directory and would orphan the items.
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { fixtureSanity, getItem, randomId, search } from "./leak.js";
import { notBuilt } from "./support.js";
import { canaryBody, expectNoCanary, expectNxEq, resultIds, type AgentName, type World } from "./world.js";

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
    notBuilt("REQ-TOOL-001", "the other five tools of the eight (brain_propose, brain_supersede, brain_withdraw, brain_reject, brain_list_pending) are not built (slice 2b); the smoke test lists three");
    notBuilt("REQ-TOOL-014", "rate limiting is not built; the throttling ticket in BP-16 follow-ups builds it");
    notBuilt("TC-AUTH-011 admin revoke", "the admin page's revoke action is not built (slice 3); the case revokes through the seam");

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
    notBuilt("TC-AUTH-013 admin page", "dave seeing the new agent on the admin page is not built (slice 3)");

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
