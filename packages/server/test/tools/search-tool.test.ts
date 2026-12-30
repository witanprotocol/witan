// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Pdp } from "../../src/authz/pdp.js";
import { INVALID_INPUT, UNAVAILABLE, type ToolOutcome } from "../../src/tools/result.js";
import { validOutput } from "../../src/tools/schemas.js";
import type { WireItem } from "../../src/tools/wire.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

describe("brain_search (REQ-TOOL-201, 202, 007, 009; REQ-RET-001 to 013)", () => {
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
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const search = (args: unknown, person = e.w.bob, agent = "ag-all", wrapPdp?: (p: Pdp) => Pdp) => e.call("brain_search", args, { person, agent, ...(wrapPdp ? { wrapPdp } : {}) });
  const page = (o: ToolOutcome): { results: WireItem[]; next_cursor?: string } => {
    expect(o.isError, JSON.stringify(o.structured)).toBe(false);
    expect(validOutput("brain_search", o.structured)).toBe(true);
    return o.structured as { results: WireItem[]; next_cursor?: string };
  };
  const titles = (o: ToolOutcome) => page(o).results.map((r) => r.title);
  const org = (title: string, content: string) => e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title, content });

  it("returns permitted items as full WireItems, the same as brain_get would, and records each in the read log", async () => {
    const id = await org("Expense policy", "Receipts above fifty euro need approval");
    const r = page(await search({ query: "expense receipts" }));
    expect(r.results.map((x) => x.id)).toEqual([id]);
    const got = (await e.call("brain_get", { item_id: id }, { person: e.w.bob })).structured as { item: WireItem };
    expect(r.results[0]).toEqual(got.item);
    const log = await e.k.db.pool.query<{ person_handle: string; recorded_scope_id: string; n: string }>(
      "select person_handle, recorded_scope_id, count(*) over () as n from readlog.entries where version_id = $1",
      [id],
    );
    expect(log.rows[0]).toMatchObject({ person_handle: e.w.bob, recorded_scope_id: e.w.scopes.org });
  });

  it("an empty visible set is an empty list, with no cursor and no count; a search never comes back empty while something is visible (the matching rule)", async () => {
    await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "Finance only", content: "hidden from bob" });
    expect(page(await search({ query: "finance" }, e.w.bob))).toEqual({ results: [] });
    await org("Policy", "nothing about it");
    expect(page(await search({ query: "zzzzqqqq" }, e.w.bob)).results).toHaveLength(1);
  });

  describe("REQ-RET-001: filtering before ranking", () => {
    it("never returns what the caller may not read: another group's item, another person's private note, a pending proposal, a withheld item, a replaced version they may still open", async () => {
      await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "Finance budget", content: "budget secrets" });
      await e.put({ scope: e.w.scopes.priv.carol, kind: "private", writer: e.w.carol, title: "Carol note", content: "budget note" });
      await e.put({ scope: e.w.scopes.priv.carol, kind: "private", status: "pending", writer: e.w.carol, title: "Carol proposal", content: "budget proposal", target: { id: e.w.scopes.org, kind: "org" } });
      await e.put({ scope: e.w.scopes.org, kind: "org", status: "withheld", writer: e.w.carol, title: "Withheld budget", content: "budget withheld" });
      await e.put({ scope: e.w.scopes.org, kind: "org", status: "superseded", writer: e.w.carol, title: "Old budget", content: "budget of last year" });
      await e.put({ scope: e.w.scopes.priv.bob, kind: "private", status: "superseded", writer: e.w.bob, title: "Old draft", content: "budget draft" });
      const open = await org("Public budget", "budget for everyone");
      const r = page(await search({ query: "budget" }, e.w.bob));
      expect(r.results.map((x) => x.id)).toEqual([open]);
      expect(titles(await search({ query: "budget" }, e.w.alice))).toContain("Finance budget");
    });

    it("an agent without read on private does not get the person's own private notes", async () => {
      await e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: "My private note", content: "private matter" });
      expect(titles(await search({ query: "private" }, e.w.alice, "ag-all"))).toEqual(["My private note"]);
      expect(titles(await search({ query: "private" }, e.w.alice, "ag-nopriv"))).toEqual([]);
    });
  });

  describe("REQ-TOOL-202 (and Kai K2-16): scope_ids is an intersection", () => {
    it("restricts to the named scopes the caller may read; a scope the caller may not read adds nothing and changes nothing", async () => {
      await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "Finance plan", content: "plan" });
      await org("Org plan", "plan");
      const plain = page(await search({ query: "plan", scope_ids: [e.w.scopes.org] }, e.w.bob));
      expect(plain.results.map((r) => r.title)).toEqual(["Org plan"]);
      const withHidden = await search({ query: "plan", scope_ids: [e.w.scopes.org, e.w.scopes.fin, "sc_00000000000000000000000000"] }, e.w.bob);
      expect(JSON.stringify(withHidden.structured)).toBe(JSON.stringify((await search({ query: "plan", scope_ids: [e.w.scopes.org] }, e.w.bob)).structured));
      const onlyHidden = await search({ query: "plan", scope_ids: [e.w.scopes.fin] }, e.w.bob);
      const onlyRandom = await search({ query: "plan", scope_ids: ["sc_00000000000000000000000000"] }, e.w.bob);
      expect(onlyHidden.structured).toEqual({ results: [] });
      expect(JSON.stringify(onlyHidden.structured)).toBe(JSON.stringify(onlyRandom.structured));
    });

    it("an empty scope_ids, and one whose IDs are all unknown, give an empty result and never the unrestricted one (REQ-TOOL-202)", async () => {
      await org("Org plan", "plan");
      expect(page(await search({ query: "plan" }, e.w.bob)).results).toHaveLength(1);
      const empty = await search({ query: "plan", scope_ids: [] }, e.w.bob);
      expect(empty.structured).toEqual({ results: [] });
      const unknown = await search({ query: "plan", scope_ids: ["sc_00000000000000000000000000", "sc_00000000000000000000000001"] }, e.w.bob);
      expect(JSON.stringify(unknown.structured)).toBe(JSON.stringify(empty.structured));
    });
  });

  describe("REQ-TOOL-201: limit and cursor", () => {
    const seed = async (n: number) => {
      for (let i = 0; i < n; i++) await org(`Handbook ${i}`, `handbook page ${i} about onboarding`);
    };

    it("pages through every result once, in a stable order, with the page size asked for", async () => {
      await seed(7);
      const seen: string[] = [];
      let cursor: string | undefined;
      let pages = 0;
      do {
        const r = page(await search({ query: "handbook onboarding", limit: 3, ...(cursor ? { cursor } : {}) }));
        expect(r.results.length).toBeLessThanOrEqual(3);
        seen.push(...r.results.map((x) => x.id));
        cursor = r.next_cursor;
        pages++;
      } while (cursor && pages < 10);
      expect(pages).toBe(3);
      expect(new Set(seen).size).toBe(7);
      expect(seen).toHaveLength(7);
    });

    it("the default page holds ten", async () => {
      await seed(12);
      const r = page(await search({ query: "handbook onboarding" }));
      expect(r.results).toHaveLength(10);
      expect(typeof r.next_cursor).toBe("string");
    });

    it("limit 50 is the largest allowed and 51 is invalid_input", async () => {
      expect(page(await search({ query: "x", limit: 50 })).results).toEqual([]);
      expect(await search({ query: "x", limit: 51 })).toBe(INVALID_INPUT);
      expect(await search({ query: "x", limit: 0 })).toBe(INVALID_INPUT);
    });

    it("a cursor of another person, another agent, another query or other scope_ids is invalid_input, the same as garbage", async () => {
      await seed(4);
      const first = page(await search({ query: "handbook", limit: 2 }, e.w.bob, "ag-all"));
      const cursor = first.next_cursor;
      expect(cursor).toBeTruthy();
      expect(page(await search({ query: "handbook", limit: 2, cursor }, e.w.bob, "ag-all")).results).toHaveLength(2);
      for (const bad of [
        await search({ query: "handbook", limit: 2, cursor }, e.w.alice, "ag-all"),
        await search({ query: "handbook", limit: 2, cursor }, e.w.bob, "ag-nopriv"),
        await search({ query: "handbooks", limit: 2, cursor }),
        await search({ query: "handbook", limit: 2, cursor, scope_ids: [e.w.scopes.org] }),
        await search({ query: "handbook", limit: 2, cursor: "not-a-cursor" }),
        await search({ query: "handbook", limit: 2, cursor: `${cursor}x` }),
      ]) {
        expect(bad).toBe(INVALID_INPUT);
      }
    });

    it("a cursor expires with the clock", async () => {
      await seed(4);
      const cursor = page(await search({ query: "handbook", limit: 2 })).next_cursor;
      e.k.clock.advanceMinutes(16); // the cursor lives 15 minutes
      await e.k.keys.tick(); // the key lease would otherwise lapse with the jump
      expect(await search({ query: "handbook", limit: 2, cursor })).toBe(INVALID_INPUT);
    });

    it("the cursor is checked before the context: an invalid cursor is invalid_input even when access cannot be decided", async () => {
      const down = (pdp: Pdp): Pdp => ({ ...pdp, health: async () => false });
      expect(await search({ query: "x", cursor: "garbage" }, e.w.bob, "ag-all", down)).toBe(INVALID_INPUT);
      expect(await search({ query: "x" }, e.w.bob, "ag-all", down)).toBe(UNAVAILABLE);
    });
  });

  describe("REQ-TOOL-009, REQ-RET-010: when the search cannot answer", () => {
    it("an embedder that is down, a decision point that is down and a projection that is not ready are all unavailable", async () => {
      await org("Policy", "text");
      e.embedder.down = true;
      try {
        expect(await search({ query: "policy" })).toBe(UNAVAILABLE);
      } finally {
        e.embedder.down = false;
      }
      expect(await search({ query: "policy" }, e.w.bob, "ag-all", (p) => ({ ...p, health: async () => false }))).toBe(UNAVAILABLE);
      await e.k.db.pool.query("delete from search.state");
      expect(await search({ query: "policy" })).toBe(UNAVAILABLE);
      await e.markReady();
      expect(page(await search({ query: "policy" })).results).toHaveLength(1);
    });

    it("an embedder that fails while embedding the query is unavailable", async () => {
      await org("Policy", "text");
      e.embedder.fail = true;
      try {
        expect(await search({ query: "policy" })).toBe(UNAVAILABLE);
      } finally {
        e.embedder.fail = false;
      }
    });

    it("a read log that cannot be written returns nothing, not the results without a log (the global table)", async () => {
      await org("Policy", "text");
      await e.k.db.pool.query("revoke insert on readlog.entries from witan_app");
      try {
        const r = await search({ query: "policy" });
        expect(r).toBe(UNAVAILABLE);
        expect(JSON.stringify(r)).not.toContain("Policy");
      } finally {
        await e.k.db.pool.query("grant insert on readlog.entries to witan_app");
      }
    });
  });

  describe("REQ-AUTHZ-043, REQ-RET-002: a permitted version that cannot be opened", () => {
    it("is left out of the page, alerts without content, and the other results are still returned", async () => {
      const good = await org("Good policy", "policy text");
      const bad = await org("Bad policy", "policy text");
      await e.k.db.pool.query("update item_versions set body = set_byte(body, 20, get_byte(body, 20) # 255) where id = $1", [bad]);
      const r = page(await search({ query: "policy" }));
      expect(r.results.map((x) => x.id)).toEqual([good]);
      expect((await settleAllAlerts(), await e.k.db.pool.query("select 1 from integrity_alerts")).rowCount).toBeGreaterThan(0);
    });
  });

  describe("REQ-AUTHZ-033: ORG2 through search", () => {
    it("a result that cites a hidden version carries no trace of it for bob, and the cited version for alice", async () => {
      const f1 = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "F1", content: "finance only" });
      const v = await org("Visible source", "sourcething");
      const org2 = await org("ORG2", "cites sourcething");
      await e.cite(org2, [f1, v]);
      await e.source(org2, f1, "declared", e.w.scopes.fin);
      await e.source(org2, v, "declared", e.w.scopes.org);
      const bob = page(await search({ query: "ORG2 cites" }, e.w.bob)).results.find((r) => r.id === org2);
      expect(bob?.provenance.sources).toEqual([{ type: "item", item_id: v }]);
      expect(JSON.stringify(bob)).not.toContain(f1);
      const alice = page(await search({ query: "ORG2 cites" }, e.w.alice)).results.find((r) => r.id === org2);
      expect(alice?.provenance.sources).toEqual([{ type: "item", item_id: f1 }, { type: "item", item_id: v }]);
    });

    // TC-LEAK-014 failed once in five full runs of the conformance gate: bob's search showed a private version with F1's title and body. It was bob's own
    // note, written by TC-LEAK-021 (a duplicate hint check) with F1's text. Every version a caller may read is a candidate, ranked, and ten fill a page
    // (the matching rule), so the note shows up whenever it ranks in the first ten. This test pins both halves: it is the reader's own, and nobody else's is.
    it("a note of bob's own that holds the text of a hidden version may show in his result; nobody else's private note and not the hidden version do", async () => {
      const f1 = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "Finance forecast CANARY-F1-TITLE", content: "Finance forecast details. CANARY-F1-BODY" });
      const v = await org("Visible source", "sourcething");
      const org2 = await org("ORG2", "cites sourcething");
      await e.cite(org2, [f1, v]);
      await e.source(org2, f1, "declared", e.w.scopes.fin);
      await e.source(org2, v, "declared", e.w.scopes.org);
      const own = await e.put({ scope: e.w.scopes.priv.bob, kind: "private", writer: e.w.bob, title: "Finance forecast CANARY-F1-TITLE", content: "Finance forecast details. CANARY-F1-BODY" });
      const theirs = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: "Finance forecast CANARY-F1-TITLE", content: "Finance forecast details. CANARY-F1-BODY" });
      const results = page(await search({ query: "ORG2 cites" }, e.w.bob)).results;
      const withCanary = results.filter((r) => JSON.stringify(r).includes("CANARY-F1-"));
      expect(withCanary.map((r) => r.id)).toEqual([own]);
      expect(withCanary[0]).toMatchObject({ status: "private", scope: { type: "private" }, provenance: { writer: { id: e.w.bob } } });
      expect(results.map((r) => r.id)).not.toContain(f1);
      expect(results.map((r) => r.id)).not.toContain(theirs);
      expect(results.find((r) => r.id === org2)?.provenance.sources).toEqual([{ type: "item", item_id: v }]);
    });
  });
});
