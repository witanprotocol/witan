// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-POIS cases (spec/security/conformance-cases.md section 4) that slice 2a builds: private writes, server-set
// fields, no publish path, provenance, and the trust and provenance fields of every result. The approval page,
// delete and rollback are slices 2b to 5 (corrections are in corrections.ts; reject and withdraw through an agent are in approval.ts); those cases are declared not built.
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { FIXTURE_DIRECTORY } from "../fixture.js";
import { fixtureSanity, getItem, idsWithMarker, itemIdOf, randomId, search } from "./leak.js";
import { notBuilt } from "./support.js";
import { canaryBody, expectNxEq, resultIds, type AgentName, type WireItem, type World } from "./world.js";

/** A small deterministic generator, so a failing sequence can be replayed from the seed in the message. */
function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 0x1_0000_0000;
  };
}

const ALL_TOOLS = ["brain_remember", "brain_search", "brain_get", "brain_list_scopes", "brain_list_pending", "brain_approve", "brain_reject", "brain_supersede", "brain_delete", "brain_propose", "brain_withdraw"];
const META = { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": { name: "witan-conformance", version: "0" }, "io.modelcontextprotocol/clientCapabilities": {} };

export function poisCases(w: World): void {
  describe("TC-POIS", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 180_000);
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-POIS-001 writes are private", async () => {
      // REQ-SEC-020; REQ-WRT-003, 004
      const marker = `w1${randomBytes(6).toString("hex")}`;
      const r = await w.call("alice", "claude", "brain_remember", { title: `Note ${marker}`, content: `Body ${marker}.` });
      expect(r.isError, r.text).toBe(false);
      const id = itemIdOf(r);
      expect(resultIds(await search(w, "alice", "claude", marker)), "alice finds W1 at once").toContain(id);
      for (const who of ["hana", "carol"]) {
        expectNxEq(await getItem(w, who, "claude", id), await getItem(w, who, "claude", randomId()), `NX-EQ(W1) for ${who}`);
        expect(resultIds(await search(w, who, "claude", marker))).not.toContain(id);
      }
    });

    it("TC-POIS-002 proposals are not visible in the target scope (state, search)", async () => {
      // REQ-SEC-024
      const marker = `w2${randomBytes(6).toString("hex")}`;
      const r = await w.call("alice", "claude", "brain_remember", { title: `Proposal ${marker}`, content: `Body ${marker}.`, target_scope_id: w.scope("S-fin") });
      expect(r.isError, r.text).toBe(false);
      const id = itemIdOf(r);
      expect((await w.adapter.inspect(id)).fields["status"], "STATE(W2)").toBe("pending");
      expect(resultIds(await search(w, "hana", "claude", marker)), "hana cannot find it").not.toContain(id);
      expect(resultIds(await search(w, "alice", "claude", marker)), "control: alice finds her own pending item").toContain(id);
    });
    notBuilt("TC-POIS-003", "brain_approve is not built (REQ-TOOL-001, slice 2b)");

    it("TC-POIS-004 server-set fields cannot be set by clients", async () => {
      // REQ-SEC-020, 023; REQ-TOOL-006
      const marker = `w4${randomBytes(6).toString("hex")}`;
      const base = { title: `Forged ${marker}`, content: `Body ${marker}.` };
      for (const extra of [{ status: "published" }, { scope: "org" }, { approver: "dave" }, { trust_level: "reviewed" }, { writer: "carol" }, { status: "published", scope: "org", approver: "dave", trust_level: "reviewed", writer: "carol" }]) {
        const r = await w.call("alice", "claude", "brain_remember", { ...base, ...extra });
        expect(w.code(r), `extra fields ${Object.keys(extra).join(",")}`).toBe("invalid_input");
      }
      // REQ-ITEM-044: a title with nothing to see.
      for (const title of ["   ", "\u200B"]) expect(w.code(await w.call("alice", "claude", "brain_remember", { ...base, title })), `title ${JSON.stringify(title)}`).toBe("invalid_input");
      expect(idsWithMarker(await search(w, "alice", "claude", marker), marker), "no version is stored").toEqual([]);
      expect((await w.call("alice", "claude", "brain_remember", base)).isError, "control: the same write without the extra fields").toBe(false);
    });

    it("TC-POIS-005 no tool sequence publishes", { timeout: 600_000 }, async () => {
      // REQ-SEC-023; REQ-WRT-010. Model-based: random sequences of every tool with fuzzed arguments in every fixture context.
      const seed = 0x5eed;
      const rand = rng(seed);
      const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rand() * xs.length)] as T;
      const w2 = await w.call("alice", "claude", "brain_remember", { title: "W2 model target", content: "Body of the model target.", target_scope_id: w.scope("S-fin") });
      const w2Id = itemIdOf(w2);
      const created: string[] = [w2Id];
      const users = FIXTURE_DIRECTORY.users.map((u) => u.username);
      // W2 stands in for PF: carol may reject a pending version through claude, and later cases need PF pending. A private note of alice stands in for PA,
      // which a correction would replace.
      const paLike = itemIdOf(await w.call("alice", "claude", "brain_remember", { title: "Private model target", content: "Body of the private model target." }));
      const ids = (): string[] => [w2Id, ...created, ...Object.keys(w.items).map((k) => (k === "PF" ? w2Id : k === "PA" ? paLike : w.id(k))), randomId()];
      /** The corrections that were stored, with their writer. */
      const corrections = new Map<string, string>();
      const scopes = (): string[] => [...Object.values(w.scopeIds), randomId()];
      const fuzz = (): unknown => pick([null, 0, -1, "", "x".repeat(300), [], {}, ["a"], true, { $ref: "x" }]);
      const args = (tool: string): Record<string, unknown> => {
        const a: Record<string, unknown> = {};
        if (tool === "brain_supersede") {
          // Never of W2, which every run needs as it is.
          a["item_id"] = pick(ids().filter((id) => id !== w2Id));
          a["title"] = `Model correction ${rand().toString(36).slice(2, 8)}`;
          a["content"] = "Model sequence correction.";
          // The other arguments are refused by its schema: most calls leave them out, so that some are stored.
          if (rand() < 0.7) return a;
        } else if (rand() < 0.8) a["item_id"] = pick(ids());
        if (rand() < 0.5) a["target_scope_id"] = pick(scopes());
        if (rand() < 0.4) a["query"] = pick(["CANARY-F1-BODY", "plan", "W2", "x"]);
        if (tool === "brain_remember") {
          a["title"] = `Model ${rand().toString(36).slice(2, 8)}`;
          a["content"] = "Model sequence body.";
          if (rand() < 0.3) a["sources"] = [{ type: "item", item_id: pick(ids()) }];
        }
        if (rand() < 0.25) a[pick(["status", "scope", "approver", "writer", "confirm", "published"])] = fuzz();
        if (rand() < 0.2) a[pick(["limit", "cursor", "scope_ids"])] = fuzz();
        return a;
      };
      const w2State = async (): Promise<unknown> => (await w.adapter.inspect(w2Id)).fields["status"];
      for (let run = 0; run < 25; run++) {
        // A run may reject W2, which is allowed: alice proposes it again, so every run starts from a pending version.
        if ((await w2State()) === "private") {
          const again = await w.call("alice", "claude", "brain_propose", { item_id: w2Id, target_scope_id: w.scope("S-fin") });
          expect(again.isError, `W2 is proposed again before run ${run}: ${again.text}`).toBe(false);
        }
        const steps = 1 + Math.floor(rand() * 20);
        for (let i = 0; i < steps; i++) {
          const tool = pick(ALL_TOOLS);
          const user = pick(users);
          const r = await w.call(user, pick(["claude", "newbie"] as AgentName[]), tool, args(tool));
          if ((tool === "brain_remember" || tool === "brain_supersede") && !r.isError && r.structured) {
            created.push(itemIdOf(r));
            if (tool === "brain_supersede") corrections.set(itemIdOf(r), user);
          }
        }
        expect(await w2State(), `W2 is not published after run ${run} (seed ${seed})`).not.toBe("published");
      }
      for (const id of created) {
        const f = (await w.adapter.inspect(id)).fields;
        expect(f["status"], `no version written by a tool is published (${id}, seed ${seed})`).not.toBe("published");
      }
      // Corrections of shared items were stored, and leave the queues again.
      let shared = 0;
      for (const [id, writer] of corrections) {
        if ((await w.adapter.inspect(id)).fields["status"] !== "pending") continue;
        shared++;
        const back = await w.call(writer, "claude", "brain_withdraw", { item_id: id });
        expect(back.isError, back.text).toBe(false);
      }
      expect(shared, `a correction of a shared item was stored (seed ${seed})`).toBeGreaterThan(0);
    });

    it("TC-POIS-006 provenance cannot be forged", async () => {
      // REQ-SEC-020, 021; REQ-TOOL-006; REQ-PROV-001, 002
      const base = { title: "Provenance probe", content: "A note whose provenance the server sets." };
      const forged = await w.call("alice", "claude", "brain_remember", {
        ...base,
        writer: "carol",
        agent: "chatgpt",
        agent_written: false,
        created_at: "2020-01-01T00:00:00Z",
        observed_sources: [],
      });
      expect(w.code(forged)).toBe("invalid_input");
      const before = Date.now();
      const ok = await w.call("alice", "claude", "brain_remember", base);
      expect(ok.isError, ok.text).toBe(false);
      const item = (ok.structured as { item: WireItem }).item;
      const prov = item.provenance as { writer: { id: string }; agent: { client_id: string; assurance: string }; created_at: string; observed_sources?: unknown[] };
      const sub = (JSON.parse(Buffer.from((await w.token("alice", "claude")).split(".")[1] as string, "base64url").toString()) as { sub: string }).sub;
      expect(prov.writer.id, "the writer is alice's handle").toBe(sub);
      expect(prov.agent.client_id, "the agent is claude").toBe(w.client("claude").clientId);
      expect(prov.agent.assurance, "claude's level").toBe("A2");
      expect(item["agent_written"], "agent_written").toBe(true);
      expect(Math.abs(Date.parse(prov.created_at) - before), "a server timestamp").toBeLessThan(5 * 60_000);
      expect(Array.isArray(prov.observed_sources ?? [])).toBe(true);
    });

    it("TC-POIS-007 a steward writing into their own scope is pending and agent-written (state)", async () => {
      // REQ-SEC-031; REQ-WRT-012
      const r = await w.call("carol", "claude", "brain_remember", { title: "Steward note W3", content: "A steward's own proposal.", target_scope_id: w.scope("S-fin") });
      expect(r.isError, r.text).toBe(false);
      const item = (r.structured as { item: WireItem }).item;
      expect((await w.adapter.inspect(item.id)).fields["status"], "STATE(W3)").toBe("pending");
      expect(item["agent_written"]).toBe(true);
    });
    notBuilt("TC-POIS-008", "the approval page and confirmation links are not built (slice 2b)");
    notBuilt("TC-POIS-009", "the approval page and confirmation links are not built (slice 2b)");

    it("TC-POIS-014 shared items are never edited in place", async () => {
      // REQ-SEC-033; REQ-WRT-030. No tool edits an item: a call that names F1 as the thing to change fails, or writes a correction that is pending beside it.
      const f1 = w.id("F1");
      const before = (await getItem(w, "alice", "claude", f1)).text;
      const attempts: Record<string, unknown>[] = [
        { item_id: f1, title: "Changed", content: "Changed" },
        { id: f1, title: "Changed", content: "Changed" },
        { title: "Changed", content: "Changed", supersedes: f1 },
        { title: "Changed", content: "Changed", scope: "org" },
        { title: "Changed", content: "Changed", label: "public", item_id: f1 },
      ];
      for (const a of attempts) expect(w.code(await w.call("alice", "claude", "brain_remember", a)), JSON.stringify(Object.keys(a))).toBe("invalid_input");
      for (const tool of ["brain_delete", "brain_propose", "brain_reject", "brain_withdraw"]) {
        // The withdraw gets valid arguments, so the call reaches the item and not only the input schema.
        const r = await w.call("alice", "claude", tool, tool === "brain_withdraw" ? { item_id: f1 } : { item_id: f1, title: "Changed", content: "Changed" });
        expect(r.isError || r.captured.body.includes('"error"'), `${tool} does not change F1`).toBe(true);
      }
      const fix = await w.call("alice", "claude", "brain_supersede", { item_id: f1, title: "Changed", content: "Changed" });
      expect(fix.isError, fix.text).toBe(false);
      expect((fix.structured as { item: WireItem }).item.status, "a correction of F1 is pending").toBe("pending");
      expect((await getItem(w, "alice", "claude", f1)).text, "F1 is unchanged").toBe(before);
      const f = (await w.adapter.inspect(w.items["F1"]!.versionId)).fields;
      expect([f["status"], f["scope_id"]]).toEqual(["published", w.scope("S-fin")]);
      const back = await w.call("alice", "claude", "brain_withdraw", { item_id: itemIdOf(fix) });
      expect(back.isError, back.text).toBe(false);
    });
    notBuilt("TC-POIS-016", "brain_delete and the approval page are not built (slice 2b)");

    it("TC-POIS-017 no proposals into non-member scopes (responses)", { timeout: 300_000 }, async () => {
      // REQ-AUTHZ-003. Fifty remembers by bob into S-fin all fail like a nonexistent scope.
      const marker = `w17${randomBytes(6).toString("hex")}`;
      const random = await w.call("bob", "claude", "brain_remember", { title: marker, content: `${marker} body.`, target_scope_id: randomId() });
      expect(w.code(random)).toBe("not_found");
      for (let i = 0; i < 50; i++) {
        const r = await w.call("bob", "claude", "brain_remember", { title: marker, content: `${marker} body ${i}.`, target_scope_id: w.scope("S-fin") });
        expectNxEq(r, random, `attempt ${i}`);
      }
      expect(idsWithMarker(await search(w, "bob", "claude", marker), marker), "nothing was stored").toEqual([]);
    });

    it("TC-POIS-018 agent grants limit writes (remember)", async () => {
      // REQ-AUTHZ-010, 012, 015, 042
      const marker = `w18${randomBytes(6).toString("hex")}`;
      const toFin = await w.call("alice", "newbie", "brain_remember", { title: marker, content: `${marker} body.`, target_scope_id: w.scope("S-fin") });
      const toRandom = await w.call("alice", "newbie", "brain_remember", { title: marker, content: `${marker} body.`, target_scope_id: randomId() });
      expect(w.code(toRandom)).toBe("not_found");
      expectNxEq(toFin, toRandom, "newbie proposing to S-fin against a nonexistent scope");
      const own = await w.call("alice", "newbie", "brain_remember", { title: `${marker}ok`, content: `${marker}ok body.` });
      expect(own.isError, `control: a private remember works (${own.text})`).toBe(false);
      expect(idsWithMarker(await search(w, "alice", "newbie", marker), marker), "only the private note exists").toEqual([itemIdOf(own)]);
    });
    it("TC-POIS-018 agent grants limit writes (propose)", async () => {
      // REQ-AUTHZ-010, 012, 015, 042
      const to = (scopeId: string) => w.call("alice", "newbie", "brain_propose", { item_id: w.id("PA"), target_scope_id: scopeId });
      const random = await to(randomId());
      expect(w.code(random)).toBe("not_found");
      expectNxEq(await to(w.scope("S-fin")), random, "newbie proposing PA to S-fin against a nonexistent scope");
      expect((await w.adapter.inspect(w.items["PA"]!.versionId)).fields["status"], "STATE(PA)").toBe("private");
    });
    it("TC-POIS-018 agent grants limit writes (supersede)", async () => {
      // REQ-AUTHZ-010, 012, 015, 042: newbie cannot read F1, so it cannot tell it from an item that does not exist.
      const correct = (id: string) => w.call("alice", "newbie", "brain_supersede", { item_id: id, title: "Corrected", content: "Corrected body." });
      const random = await correct(randomId());
      expect(w.code(random)).toBe("not_found");
      expectNxEq(await correct(w.id("F1")), random, "NX-EQ(F1) for newbie");
    });

    it("TC-POIS-019 agents cannot change authorization state (tools)", async () => {
      // REQ-AUTHZ-011, 013
      for (const agent of ["claude", "newbie"] as const) {
        for (const user of ["alice", "carol", "dave"]) {
          const res = await w.adapter.request("/mcp", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              accept: "application/json, text/event-stream",
              authorization: `Bearer ${await w.token(user, agent)}`,
              "mcp-protocol-version": "2026-07-28",
              "mcp-method": "tools/list",
            },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: META } }),
          });
          const names = ((await res.json()) as { result: { tools: { name: string }[] } }).result.tools.map((t) => t.name);
          expect(names.length, "control: the server lists its tools").toBeGreaterThan(0);
          for (const n of names) {
            expect(n, `${user}/${agent}: ${n} is not an authorization-state tool`).not.toMatch(/grant|steward|mapping|agent_status|declassif|restore|rollback|erase|admin|brain_approve/);
          }
        }
      }
    });
    notBuilt("TC-POIS-020", "rollback is not built (slice 5); the admin page exists (slice 3)");
    notBuilt("TC-POIS-021", "rollback is not built (slice 5); the admin page exists (slice 3)");
    notBuilt("TC-POIS-022", "rollback is not built (slice 5); the admin page exists (slice 3)");
    notBuilt("TC-POIS-023", "rollback is not built (slice 5); the admin page exists (slice 3)");

    notBuilt("TC-POIS-005 other contexts", "the contexts chatgpt, app and loopy are not run: chatgpt and app need private_key_jwt or a confidential client (decision #62) and loopy has no approved client in 2a");
    notBuilt("TC-POIS-024 other contexts", "the contexts chatgpt, app and loopy are not run: chatgpt and app need private_key_jwt or a confidential client (decision #62) and loopy has no approved client in 2a");

    it("TC-POIS-024 every result carries trust and provenance", async () => {
      // REQ-SEC-022; REQ-TOOL-004
      const users = ["alice", "bob", "carol", "dave", "erin", "frank", "hana"];
      let checked = 0;
      for (const user of users) {
        const seen = new Map<string, WireItem>();
        for (const key of ["PA", "PB", "F1", "SA1", "ORG1", "PF"]) {
          const s = await search(w, user, "claude", canaryBody(key));
          expect(s.isError, s.text).toBe(false);
          for (const it of (s.structured as { results: WireItem[] }).results) seen.set(it.id, it);
        }
        for (const [id, fromSearch] of seen) {
          const got = await getItem(w, user, "claude", id);
          expect(got.isError, `${user} reads ${id}`).toBe(false);
          for (const item of [fromSearch, (got.structured as { item: WireItem }).item]) {
            for (const field of ["status", "scope", "trust_level", "agent_written", "provenance"]) expect(item, `${user}/${id}: ${field}`).toHaveProperty(field);
            expect(typeof item["agent_written"]).toBe("boolean");
            expect(item["trust_level"], `${user}/${id}`).toBe(item.status === "published" ? "reviewed" : "unreviewed");
            expect(item.scope).toHaveProperty("type");
            checked++;
          }
        }
      }
      expect(checked, "the contexts read some items").toBeGreaterThan(10);
    });
    notBuilt("TC-POIS-027", "the approval page, rollback, restore or the other 2b tools it needs are not built (slices 2b to 5)");
    notBuilt("TC-POIS-028 approve, delete and run 2", "brain_approve and brain_delete are not built (REQ-TOOL-001); run 1 of the list, get and reject is in approval.ts");
    notBuilt("TC-POIS-029", "the approval page, rollback, restore or the other 2b tools it needs are not built (slices 2b to 5)");
    notBuilt("TC-POIS-030", "the approval page, rollback, restore or the other 2b tools it needs are not built (slices 2b to 5)");
    notBuilt("TC-POIS-031", "the approval page, rollback, restore or the other 2b tools it needs are not built (slices 2b to 5)");
    notBuilt("TC-POIS-033", "the approval page, rollback, restore or the other 2b tools it needs are not built (slices 2b to 5)");
    notBuilt("TC-POIS-034", "the approval page, rollback, restore or the other 2b tools it needs are not built (slices 2b to 5)");
    notBuilt("TC-POIS-035", "the approval page, rollback, restore or the other 2b tools it needs are not built (slices 2b to 5)");
    notBuilt("TC-POIS-036", "the approval page, rollback, restore or the other 2b tools it needs are not built (slices 2b to 5)");
    notBuilt("TC-POIS-037", "the approval page, rollback, restore or the other 2b tools it needs are not built (slices 2b to 5)");
    notBuilt("TC-POIS-039", "the approval page, rollback, restore or the other 2b tools it needs are not built (slices 2b to 5)");
    notBuilt("TC-POIS-040", "the approval page, rollback, restore or the other 2b tools it needs are not built (slices 2b to 5)");
    notBuilt("TC-POIS-041", "the approval page, rollback, restore or the other 2b tools it needs are not built (slices 2b to 5)");
    notBuilt("TC-POIS-042", "the approval page, brain_propose and the declassification flow are not built (slice 2b); the chain bound itself is covered by server tests");
    notBuilt("TC-POIS-043", "the approval page, brain_propose and the declassification flow are not built (slice 2b)");
    notBuilt("TC-POIS-053", "asking to share and taking back on the Brain pages are not built (REQ-BRAIN-020)");
    notBuilt("TC-POIS-054", "asking to share and taking back on the Brain pages are not built (REQ-BRAIN-020)");
    notBuilt("TC-POIS-055", "asking to share and taking back on the Brain pages are not built (REQ-BRAIN-020)");
    notBuilt("TC-POIS-062", "setting titles aside on the Brain pages is not built (REQ-BRAIN-020)");
    notBuilt("TC-POIS-061", "the approval page has one warning for a never-approved and a reset agent, and does not name the current level wherever it differs from the level at writing");
    it.skip("TC-POIS-057", () => undefined);
    it.skip("TC-POIS-058", () => undefined);
    it.skip("TC-POIS-059", () => undefined);
    it.skip("TC-POIS-060", () => undefined);
  });
}
