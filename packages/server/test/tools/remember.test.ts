// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { Pdp } from "../../src/authz/pdp.js";
import { NOT_FOUND, UNAVAILABLE, type ToolOutcome } from "../../src/tools/result.js";
import { validOutput } from "../../src/tools/schemas.js";
import type { WireItem } from "../../src/tools/wire.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

describe("brain_remember (REQ-TOOL-101 to 104)", () => {
  let e: ToolEnv;
  beforeAll(async () => {
    e = await startToolEnv();
  });
  afterAll(async () => {
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
  });

  const remember = (args: unknown, person = e.w.alice, agent = "ag-all", wrapPdp?: (p: Pdp) => Pdp) => e.call("brain_remember", args, { person, agent, ...(wrapPdp ? { wrapPdp } : {}) });
  const item = (o: ToolOutcome): WireItem => {
    expect(o.isError, JSON.stringify(o.structured)).toBe(false);
    expect(validOutput("brain_remember", o.structured)).toBe(true);
    return (o.structured as { item: WireItem }).item;
  };
  const count = async (sql: string): Promise<number> => Number((await e.k.db.pool.query<{ n: string }>(sql)).rows[0]?.n);
  const versions = () => count("select count(*) as n from item_versions");

  describe("REQ-TOOL-101: the server sets the writer, the agent and the time", () => {
    it("a private write is private, in the writer's own scope, written by the token's person through the token's agent", async () => {
      const w = item(await remember({ title: "Cash runway", content: "Twelve months." }));
      expect(w).toMatchObject({
        org_id: e.w.orgId,
        status: "private",
        scope: { id: e.w.scopes.priv.alice, type: "private", name: "Private" },
        title: "Cash runway",
        content: "Twelve months.",
        agent_written: true,
        trust_level: "unreviewed",
        provenance: { writer: { id: e.w.alice, type: "user" }, agent: { client_id: "ag-all", assurance: "A3" }, created_at: e.k.clock.now().toISOString(), sources: [] },
      });
      expect("version" in w).toBe(false);
      expect("target_scope" in w).toBe(false);
      expect("observed_sources" in w.provenance).toBe(false);
      expect(await versions()).toBe(1);
    });

    it("content is stored and returned byte for byte, astral characters, line endings and trailing spaces included", async () => {
      const content = "line one \r\nline two\n\n😀 𝒳 \u{1F9D1}‍\u{1F4BB}  \ttrailing   ";
      const w = item(await remember({ title: "😀", content }));
      expect(w.content).toBe(content);
      const got = await e.call("brain_get", { item_id: w.id }, { person: e.w.alice });
      expect((got.structured as { item: WireItem }).item.content).toBe(content);
    });

    it("a note with U+0000 is remembered, found by brain_search on a word beside it, and read back unchanged (Remy-1)", async () => {
      const content = "alpha\u0000zebrafish beta";
      const w = item(await remember({ title: "nul\u0000title", content }));
      expect(w.content).toBe(content);
      const found = await e.call("brain_search", { query: "zebrafish" }, { person: e.w.alice });
      expect(found.isError, JSON.stringify(found.structured)).toBe(false);
      expect((found.structured as { results: WireItem[] }).results.map((r) => r.id)).toContain(w.id);
      const got = await e.call("brain_get", { item_id: w.id }, { person: e.w.alice });
      expect((got.structured as { item: WireItem }).item).toMatchObject({ title: "nul\u0000title", content });
    });

    it("the largest title and content the schema allows are accepted, one more code point is invalid_input and stores nothing", async () => {
      item(await remember({ title: "😀".repeat(200), content: "😀".repeat(16384) }));
      // A title needs one visible character (REQ-ITEM-044); white space and invisible code points around it are kept.
      expect(item(await remember({ title: " \u200Bx ", content: "c" })).title).toBe(" \u200Bx ");
      const before = await versions();
      const blank = ["", "   ", " \t\r\n\u00A0\u3000", "\u200B\u200D\uFEFF\u202E\u3164\u{E0041}", "\u0000\u0007 ", "\u2800", " \uFFF9\uFFFA\uFFFB"].map((title) => ({ title, content: "x" }));
      for (const bad of [{ title: "😀".repeat(201), content: "x" }, { title: "t", content: "😀".repeat(16385) }, ...blank, { title: "t", content: "" }]) {
        const r = await remember(bad);
        expect(r.structured).toMatchObject({ error: { code: "invalid_input" } });
      }
      expect(await versions()).toBe(before);
    });

    it("no field of the server can be supplied: a writer, agent, status, scope, timestamp or agent_written is invalid_input and names nothing", async () => {
      for (const extra of ["writer", "agent", "approver", "created_at", "status", "scope", "agent_written", "trust_level", "canary_property_91"]) {
        const r = await remember({ title: "t", content: "c", [extra]: "x" });
        expect(r.structured, extra).toMatchObject({ error: { code: "invalid_input" } });
        expect(JSON.stringify(r)).not.toContain(extra);
      }
      expect(await versions()).toBe(0);
    });

    it("a label of the deployment's set is returned with its rank; any other label is invalid_input (REQ-ITEM-031)", async () => {
      expect(item(await remember({ title: "t", content: "c", label: "Confidential" })).label).toEqual({ name: "Confidential", rank: 2 });
      expect((await remember({ title: "t", content: "c", label: "Top secret" })).structured).toMatchObject({ error: { code: "invalid_input" } });
    });

    it("content equal to a hidden item gets the same answer as novel content: no duplicate hint, no similarity (REQ-AUTHZ-037)", async () => {
      await e.put({ scope: e.w.scopes.other, kind: "group", writer: e.w.carol, title: "Hidden plan", content: "the very same sentence" });
      const dup = item(await remember({ title: "Hidden plan", content: "the very same sentence" }, e.w.bob));
      await e.k.db.pool.query("truncate readlog.entries"); // a write is itself recorded as read (REQ-SEC-070), and the next write would observe it
      const novel = item(await remember({ title: "Novel plan", content: "a sentence nobody wrote" }, e.w.bob));
      const shape = (w: WireItem) => JSON.stringify({ ...w, id: "", title: "", content: "", provenance: { ...w.provenance, created_at: "" } });
      expect(shape(dup)).toBe(shape(novel));
    });
  });

  describe("REQ-TOOL-102: a target scope", () => {
    it("a group scope the person belongs to makes a pending version that names its target scope", async () => {
      const w = item(await remember({ title: "Finance note", content: "x", target_scope_id: e.w.scopes.fin }));
      expect(w).toMatchObject({ status: "pending", scope: { id: e.w.scopes.priv.alice, type: "private", name: "Private" }, target_scope: { id: e.w.scopes.fin, type: "group", name: "Finance" } });
      expect(await count("select count(*) as n from proposals")).toBe(1);
      expect((await e.k.db.pool.query<{ event: string }>("select event from version_events order by event")).rows.map((r) => r.event)).toEqual(["propose", "write"]);
    });

    it("the org scope is a target too", async () => {
      expect(item(await remember({ title: "t", content: "c", target_scope_id: e.w.scopes.org })).target_scope).toEqual({ id: e.w.scopes.org, type: "org", name: "Acme" });
    });

    it("a scope the person is not a member of, a random scope and a private scope all give the one NOT_FOUND and store nothing", async () => {
      const random = await remember({ title: "t", content: "c", target_scope_id: "sc_00000000000000000000000000" }, e.w.bob);
      const notMember = await remember({ title: "t", content: "c", target_scope_id: e.w.scopes.fin }, e.w.bob);
      const priv = await remember({ title: "t", content: "c", target_scope_id: e.w.scopes.priv.bob }, e.w.bob);
      const others = await remember({ title: "t", content: "c", target_scope_id: e.w.scopes.priv.alice }, e.w.bob);
      for (const r of [random, notMember, priv, others]) expect(r).toBe(NOT_FOUND);
      // The words fit a scope as well as an item (#101), and say the same for a scope that is absent and one the person cannot see.
      for (const r of [random, notMember]) expect(r.structured).toEqual({ error: { code: "not_found", message: "No item or scope with this id is available to you." } });
      expect(JSON.stringify([notMember, priv, others].map((r) => r.structured))).toBe(JSON.stringify([random, random, random].map((r) => r.structured)));
      expect(await versions()).toBe(0);
    });

    it("an agent that may not propose to the scope gets the same NOT_FOUND as for a random scope; the org scope still works for it", async () => {
      expect(await remember({ title: "t", content: "c", target_scope_id: e.w.scopes.fin }, e.w.alice, "ag-nopropose")).toBe(NOT_FOUND);
      expect(await versions()).toBe(0);
      expect(item(await remember({ title: "t", content: "c", target_scope_id: e.w.scopes.org }, e.w.alice, "ag-nopropose")).status).toBe("pending");
    });

    it("a T2 result names its target scope even when the agent holds no read on it (REQ-ITEM-013)", async () => {
      const w = item(await remember({ title: "t", content: "c", target_scope_id: e.w.scopes.fin }, e.w.alice, "ag-wonly"));
      expect(w.target_scope).toEqual({ id: e.w.scopes.fin, type: "group", name: "Finance" });
    });
  });

  describe("REQ-TOOL-104: the agent's write_private grant", () => {
    it("an agent without write_private on private gets NOT_FOUND and nothing is stored, in either database", async () => {
      const dek = async () => Number((await e.kr.query<{ n: string }>("select count(*) as n from item_data_keys")).rows[0]?.n);
      const before = await dek();
      expect(await remember({ title: "t", content: "c" }, e.w.alice, "ag-nowrite")).toBe(NOT_FOUND);
      expect(await versions()).toBe(0);
      expect(await dek()).toBe(before);
    });

    it("an agent with write_private and a deny on read for private still gets the new version back", async () => {
      const w = item(await remember({ title: "Written blind", content: "c" }, e.w.alice, "ag-wonly"));
      expect(w.scope.type).toBe("private");
      expect((await e.call("brain_get", { item_id: w.id }, { person: e.w.alice, agent: "ag-wonly" }))).toBe(NOT_FOUND); // it may write it, not read it back
      expect((await e.call("brain_get", { item_id: w.id }, { person: e.w.alice, agent: "ag-all" })).isError).toBe(false);
    });
  });

  describe("REQ-TOOL-103: citations", () => {
    it("a visible published version can be cited; the result lists it in the declared order with an outside document", async () => {
      const o = await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "Policy", content: "p" });
      const w = item(await remember({ title: "t", content: "c", sources: [{ type: "external", uri: "https://example.com/a", title: "A" }, { type: "item", item_id: o }] }));
      expect(w.provenance.sources).toEqual([{ type: "external", uri: "https://example.com/a", title: "A" }, { type: "item", item_id: o }]);
    });

    it("a version that is hidden, absent or another writer's pending gives the one NOT_FOUND and the whole write is rejected", async () => {
      const hidden = await e.put({ scope: e.w.scopes.other, kind: "group", writer: e.w.carol, title: "HR", content: "h" });
      const pending = await e.put({ scope: e.w.scopes.priv.carol, kind: "private", status: "pending", writer: e.w.carol, title: "P", content: "p", target: { id: e.w.scopes.org, kind: "org" } });
      const visible = await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "V", content: "v" });
      const bad = [hidden, pending, "iv_00000000000000000000000000"];
      for (const b of bad) {
        expect(await remember({ title: "t", content: "c", sources: [{ type: "item", item_id: visible }, { type: "item", item_id: b }] }, e.w.alice)).toBe(NOT_FOUND);
      }
      expect(await versions()).toBe(3);
    });

    it("the caller's own pending version can be cited", async () => {
      const mine = item(await remember({ title: "mine", content: "c", target_scope_id: e.w.scopes.org }));
      expect(item(await remember({ title: "t", content: "c", sources: [{ type: "item", item_id: mine.id }] })).provenance.sources).toEqual([{ type: "item", item_id: mine.id }]);
    });
  });

  describe("REQ-PROV-007, REQ-SEC-035: observed sources", () => {
    it("what the person was shown within the window is recorded and returned, filtered for the writing agent", async () => {
      const shown = await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "Shown", content: "s" });
      const note = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: "Note", content: "n" });
      await e.call("brain_get", { item_id: shown }, { person: e.w.alice });
      await e.call("brain_get", { item_id: note }, { person: e.w.alice });
      // Written through an agent that may not read private: the note was seen through another agent, and is left out without a trace.
      const viaWonly = item(await remember({ title: "t", content: "c" }, e.w.alice, "ag-wonly"));
      expect(viaWonly.provenance.observed_sources).toEqual([{ type: "item", item_id: shown }]);
      expect(JSON.stringify(viaWonly)).not.toContain(note);
      const viaAll = item(await remember({ title: "t2", content: "c" }));
      // The first write was returned to her as well, so it is observed too (REQ-SEC-070 item 1).
      expect(viaAll.provenance.observed_sources?.map((o) => o.item_id)).toEqual([note, shown, viaWonly.id].sort());
    });
  });

  describe("REQ-SEC-070 and REQ-TOOL-009: the read log and the context", () => {
    it("the new version is recorded in the read log of its writer", async () => {
      const w = item(await remember({ title: "t", content: "c" }));
      const rows = await e.k.db.pool.query<{ person_handle: string; recorded_scope_id: string }>("select person_handle, recorded_scope_id from readlog.entries where version_id = $1", [w.id]);
      expect(rows.rows).toEqual([{ person_handle: e.w.alice, recorded_scope_id: e.w.scopes.priv.alice }]);
    });

    it("an embedder that is down is unavailable before any lookup, and the same for an existing and a random target", async () => {
      e.embedder.down = true;
      try {
        const real = await remember({ title: "t", content: "c", target_scope_id: e.w.scopes.fin });
        const random = await remember({ title: "t", content: "c", target_scope_id: "sc_00000000000000000000000000" });
        expect(real).toBe(UNAVAILABLE);
        expect(random).toBe(UNAVAILABLE);
      } finally {
        e.embedder.down = false;
      }
      expect(await versions()).toBe(0);
    });

    it("a decision point that cannot answer is unavailable, identical for a hidden and a random target, and stores nothing", async () => {
      const down = (pdp: Pdp): Pdp => ({ ...pdp, health: async () => false });
      expect(await remember({ title: "t", content: "c", target_scope_id: e.w.scopes.other }, e.w.alice, "ag-all", down)).toBe(UNAVAILABLE);
      expect(await remember({ title: "t", content: "c", target_scope_id: "sc_00000000000000000000000000" }, e.w.alice, "ag-all", down)).toBe(UNAVAILABLE);
      expect(await versions()).toBe(0);
    });

    it("an embedder that fails during the write stores nothing and is unavailable", async () => {
      e.embedder.fail = true;
      try {
        expect(await remember({ title: "t", content: "c" })).toBe(UNAVAILABLE);
      } finally {
        e.embedder.fail = false;
      }
      expect(await versions()).toBe(0);
    });

    it("a read log that cannot be written stores nothing and is unavailable (the global table)", async () => {
      await e.k.db.pool.query("revoke insert on readlog.entries from witan_app");
      try {
        expect(await remember({ title: "t", content: "c" })).toBe(UNAVAILABLE);
      } finally {
        await e.k.db.pool.query("grant insert on readlog.entries to witan_app");
      }
      expect(await versions()).toBe(0);
    });
  });
});
