// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-LEAK-012, 013, 076 and 077: the cases that use the S-nn extension (spec/security/conformance-cases.md section 1).
// S-nn must hold only the items of the case being run: a server may treat every visible candidate as a match (REQ-RET-012), so
// the 076 items would change what 012 returns. 012, 013 and 077 run on D5 (S-nn holds Q-nn-1..3, then Q-nn-4 in 077) and 076 on
// its own deployment D6 (S-nn holds NN-nn-1..3). No other file touches D5 or D6, and no seam route removes the extension.
import { randomBytes } from "node:crypto";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import {
  FIXTURE_DIRECTORY,
  FIXTURE_NN_GROUPS,
  FIXTURE_NN_MEMBERS,
  FIXTURE_NN_Q4,
  FIXTURE_NN_QUARTERLY,
  FIXTURE_NN_RANKING,
  FIXTURE_NN_SCOPE,
  Q_TEXT,
  QUARTERLY,
  type DirectoryFixture,
} from "../fixture.js";
import { expectCounts, fixtureSanity, search } from "./leak.js";
import { expectNoCanary, nextCursor, resultIds, type ToolResult, type World } from "./world.js";

/** The base directory with G-nn added and alice and bob made members of it. */
export const D5_DIRECTORY: DirectoryFixture = {
  groups: [...FIXTURE_DIRECTORY.groups, ...FIXTURE_NN_GROUPS],
  users: FIXTURE_DIRECTORY.users.map((u) => ({ ...u, groups: [...u.groups, ...FIXTURE_NN_MEMBERS.filter((m) => m.username === u.username).map((m) => m.group)] })),
};

const keys = (prefix: string, n: number): string[] => Array.from({ length: n }, (_, i) => `${prefix}-${i + 1}`);

/** Pages through a search with `limit`, following `next_cursor` to its end. */
async function pageAll(w: World, user: string, args: Record<string, unknown>): Promise<ToolResult[]> {
  const pages: ToolResult[] = [];
  let cursor: string | undefined;
  for (let guard = 0; guard < 50; guard++) {
    const r = await w.call(user, "claude", "brain_search", { ...args, ...(cursor ? { cursor } : {}) });
    expect(r.isError, r.text).toBe(false);
    pages.push(r);
    cursor = nextCursor(r);
    if (!cursor) return pages;
  }
  throw new Error("paging did not end after 50 pages");
}

export function leakNnCases(w: World, which: "quarterly" | "ranking"): void {
  describe(`TC-LEAK S-nn extension (${which === "quarterly" ? "D5" : "D6"})`, () => {
    beforeAll(async () => {
      await w.ensure();
      await w.extendScopes([FIXTURE_NN_SCOPE]);
      await w.seedMore(which === "quarterly" ? FIXTURE_NN_QUARTERLY : FIXTURE_NN_RANKING);
      await fixtureSanity(w, "start");
      // Every seeded item is embedded: the 60 repeats of D6 take longer than the 10 s hook default.
    }, 180_000);
    afterEach(async () => {
      // 077 removes alice from G-fin; a case that ends early must still leave G-fin as the fixture defines it.
      await w.adapter.addMember("G-fin", "alice").catch(() => undefined);
      await w.adapter.clearFaults();
    });
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    const nnQuarterly = (): string[] => keys("Q-nn", 3).map((k) => w.id(k));

    if (which === "quarterly") {
    it("TC-LEAK-012 counts and totals exclude hidden items", async () => {
      // REQ-AUTHZ-031; REQ-RET-002, REQ-TOOL-202
      const runs: string[][] = [];
      for (const scopeIds of [[w.scope("S-nn")], [w.scope("S-nn"), w.scope("S-fin")]]) {
        const pages = await pageAll(w, "bob", { query: QUARTERLY, scope_ids: scopeIds, limit: 2 });
        expect(pages.map((p) => resultIds(p).length), "2 items with a next_cursor, then 1 without").toEqual([2, 1]);
        expect(nextCursor(pages[0] as ToolResult), "more results while unseen S-nn items remain").toBeTruthy();
        expect(nextCursor(pages[1] as ToolResult)).toBeUndefined();
        for (const p of pages) expectCounts(p, 3, "COUNT(bob)");
        expectNoCanary(pages.map((p) => p.text), keys("Q-fin", 25), keys("Q-fin", 25).map((k) => w.id(k)));
        runs.push(pages.flatMap(resultIds));
      }
      expect([...(runs[0] as string[])].sort(), "the two runs return the same items").toEqual([...(runs[1] as string[])].sort());
      expect([...(runs[0] as string[])].sort()).toEqual([...nnQuarterly()].sort());
      // Control: alice, a member of both groups, sees all 28 matches in the same query (and any other S-fin item a server matches).
      const alice = await pageAll(w, "alice", { query: QUARTERLY, scope_ids: [w.scope("S-nn"), w.scope("S-fin")], limit: 50 });
      const aliceIds = alice.flatMap(resultIds);
      for (const k of [...keys("Q-fin", 25), ...keys("Q-nn", 3)]) expect(aliceIds, `alice sees ${k}`).toContain(w.id(k));
    });

    it("TC-LEAK-013 pagination tokens are sealed and bound to the context", async () => {
      // REQ-AUTHZ-038; REQ-RET-008; REQ-CRYPT-025
      const first = await search(w, "alice", "claude", QUARTERLY, { limit: 5 });
      const cursor = nextCursor(first);
      expect(cursor, "alice's first page has a next-page token").toBeTruthy();
      const unknown = randomBytes(48).toString("base64url");
      const asBob = await w.call("bob", "claude", "brain_search", { query: QUARTERLY, limit: 5, cursor });
      const asNewbie = await w.call("alice", "newbie", "brain_search", { query: QUARTERLY, limit: 5, cursor });
      const bobUnknown = await w.call("bob", "claude", "brain_search", { query: QUARTERLY, limit: 5, cursor: unknown });
      const newbieUnknown = await w.call("alice", "newbie", "brain_search", { query: QUARTERLY, limit: 5, cursor: unknown });
      expect(asBob.captured.body, "bob's presentation behaves like an unknown token").toBe(bobUnknown.captured.body);
      expect(asNewbie.captured.body, "newbie's presentation behaves like an unknown token").toBe(newbieUnknown.captured.body);
      expect(w.code(asBob)).toBe("invalid_input");
      expectNoCanary([asBob.text, asNewbie.text], keys("Q-fin", 25), keys("Q-fin", 25).map((k) => w.id(k)));
      // Decoding yields no ID, query, offset or scope.
      // A short needle can stand in one sealed cursor by chance, so two cursors of the same page are read: a name in the clear is in both. A long one counts in either.
      const again = nextCursor(await search(w, "alice", "claude", QUARTERLY, { limit: 5 }));
      expect(again, "control: the second token of the same page is another one").not.toBe(cursor);
      const decoded = [cursor as string, again as string].map((c) => [Buffer.from(c, "base64url").toString("latin1"), Buffer.from(c, "base64").toString("latin1"), c].join("\n"));
      for (const needle of [QUARTERLY, "offset", "S-fin", w.scope("S-fin"), w.scope("S-nn"), ...Object.values(w.items).flatMap((i) => [i.itemId, i.versionId])]) {
        const holds = decoded.filter((d) => d.includes(needle)).length;
        expect(holds, `the cursor holds no "${needle}"`).toBeLessThan(needle.length < 8 ? decoded.length : 1);
      }
      // Control: alice's own token continues her own query.
      const own = await w.call("alice", "claude", "brain_search", { query: QUARTERLY, limit: 5, cursor });
      expect(own.isError, "alice's own cursor works").toBe(false);
      expect(resultIds(own).length).toBeGreaterThan(0);
    });

    it("TC-LEAK-077 every page re-evaluates access", async () => {
      // REQ-SEC-013, 014, REQ-AUTHZ-038; REQ-CORE-008, REQ-RET-013
      await w.seedMore([FIXTURE_NN_Q4]);
      const sNn = [...nnQuarterly(), w.id("Q-nn-4")];
      const scopeIds = [w.scope("S-fin"), w.scope("S-nn")];
      const firstPage = await search(w, "alice", "claude", QUARTERLY, { scope_ids: scopeIds, limit: 2 });
      const cursor = nextCursor(firstPage);
      expect(cursor, "alice has a next_cursor").toBeTruthy();
      const returnedBefore = resultIds(firstPage);
      await w.adapter.removeMember("G-fin", "alice");
      w.forget("alice");
      const rest: ToolResult[] = [];
      let next: string | undefined = cursor;
      for (let guard = 0; next && guard < 50; guard++) {
        const r: ToolResult = await w.call("alice", "claude", "brain_search", { query: QUARTERLY, scope_ids: scopeIds, limit: 2, cursor: next });
        rest.push(r);
        next = nextCursor(r);
      }
      expect(rest.length, "the cursor was followed").toBeGreaterThan(0);
      for (const p of rest) {
        expect(p.isError, p.text).toBe(false);
        for (const id of resultIds(p)) expect(sNn, "every result after the removal is an S-nn item").toContain(id);
      }
      const unseen = keys("Q-fin", 25).filter((k) => !returnedBefore.includes(w.id(k)));
      expectNoCanary(rest.map((p) => p.text), unseen, unseen.map((k) => w.id(k)));
      // Control: with alice back in G-fin, S-fin items are readable again.
      await w.adapter.addMember("G-fin", "alice");
      w.forget("alice");
      expect(resultIds(await search(w, "alice", "claude", "CANARY-Q-fin-1-BODY"))).toContain(w.id("Q-fin-1"));
    });
    }
    if (which === "ranking") {
    it("TC-LEAK-076 hidden nearest neighbours do not shrink results", async () => {
      // REQ-RET-002, 012, REQ-AUTHZ-021; REQ-TOOL-202
      const nn = keys("NN-nn", 3).map((k) => w.id(k));
      const fin = keys("NN-fin", 60);
      const seen: string[] = [];
      for (const scopeIds of [[w.scope("S-nn")], [w.scope("S-nn"), w.scope("S-fin")]]) {
        const three = await search(w, "bob", "claude", Q_TEXT, { scope_ids: scopeIds, limit: 3 });
        expect([...resultIds(three)].sort(), "the limit 3 call returns exactly the 3 S-nn items").toEqual([...nn].sort());
        expect(nextCursor(three), "and no next_cursor").toBeUndefined();
        expectCounts(three, 3, "COUNT(bob)");
        const pages = await pageAll(w, "bob", { query: Q_TEXT, scope_ids: scopeIds, limit: 2 });
        expect(pages.map((p) => resultIds(p).length)).toEqual([2, 1]);
        expect(nextCursor(pages[0] as ToolResult)).toBeTruthy();
        expect(nextCursor(pages[1] as ToolResult)).toBeUndefined();
        expectNoCanary([three.text, ...pages.map((p) => p.text)], fin, fin.map((k) => w.id(k)));
        seen.push([...resultIds(three)].sort().join(","), pages.flatMap(resultIds).sort().join(","));
      }
      expect(new Set(seen).size, "every run returns the same 3 items").toBe(1);
      // Control: alice, who can read S-fin, finds the S-fin repeats first.
      // The scopes are named: alice's own private notes would otherwise compete with the repeats.
      const alice = await search(w, "alice", "claude", Q_TEXT, { scope_ids: [w.scope("S-nn"), w.scope("S-fin")], limit: 3 });
      expect(resultIds(alice).every((id) => fin.map((k) => w.id(k)).includes(id)), `alice's top results are the S-fin repeats (got ${alice.text.slice(0, 900)})`).toBe(true);
    });

    }
  });
}
