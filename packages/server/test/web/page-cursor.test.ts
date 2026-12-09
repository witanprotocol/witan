// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The page cursors and the fill loop of the queues and the audit view (plan Task 13; REQ-WRT-029 items 1, 2 and 4, REQ-CRYPT-025).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { fillPage, InvalidCursor, openPageCursor, sealPageCursor, type PageBinding } from "../../src/web/page-cursor.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

describe("page cursors", () => {
  let k: Keyed;
  beforeAll(async () => {
    k = await startKeyed();
  });
  afterAll(async () => {
    await k.stop();
  });

  const binding = (over: Partial<PageBinding> = {}): PageBinding => ({ kind: "page:approval", viewer: "p_carol", sessionId: "ps-1", filters: { scope: "sc_fin", agent: null, order: "oldest" }, ...over });
  const cur = { dir: "after" as const, pos: ["2026-12-03T10:00:00.000001", "iv_abc"] };

  it("round-trips the direction and position, is opaque, and does not depend on the order of the filter keys", () => {
    const token = sealPageCursor(k.keys, k.clock, binding(), cur);
    expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(token).not.toContain("iv_abc");
    expect(openPageCursor(k.keys, k.clock, binding({ filters: { order: "oldest", agent: null, scope: "sc_fin" } }), token)).toEqual(cur);
  });

  it("is refused, with the one error, in another page session, of another kind, for another viewer, with other filters, altered, or garbage", () => {
    const token = sealPageCursor(k.keys, k.clock, binding(), cur);
    const altered = token.slice(0, -4) + (token.endsWith("AAAA") ? "BBBB" : "AAAA");
    for (const [b, t] of [
      [binding({ sessionId: "ps-2" }), token],
      [binding({ kind: "page:declassify" }), token],
      [binding({ kind: "page:audit" }), token],
      [binding({ viewer: "p_dave" }), token],
      [binding({ filters: { scope: "sc_ops", agent: null, order: "oldest" } }), token],
      [binding({ filters: { scope: "sc_fin", agent: null, order: "newest" } }), token],
      [binding({ filters: { scope: "sc_fin", agent: "ag_x", order: "oldest" } }), token],
      [binding(), altered],
      [binding(), "not a cursor"],
      [binding(), ""],
    ] as const) {
      expect(() => openPageCursor(k.keys, k.clock, b, t)).toThrow(InvalidCursor);
    }
  });

  it("stops working after 15 minutes", () => {
    const token = sealPageCursor(k.keys, k.clock, binding(), cur);
    k.clock.advanceMinutes(15);
    expect(() => openPageCursor(k.keys, k.clock, binding(), token)).toThrow(InvalidCursor);
  });

  describe("the fill loop", () => {
    // Twelve permitted rows in order; rows 3 and 4 fail to open.
    const rows = Array.from({ length: 12 }, (_, i) => ({ id: `r${String(i).padStart(2, "0")}` }));
    const failing = new Set(["r03", "r04"]);
    function world() {
      const opened: string[] = [];
      return {
        opened,
        next: async (dir: "after" | "before", pos: readonly string[] | null, n: number) => {
          const at = pos === null ? (dir === "after" ? -1 : rows.length) : rows.findIndex((r) => r.id === pos[0]);
          return dir === "after" ? rows.slice(at + 1, at + 1 + n) : rows.slice(Math.max(0, at - n), at).reverse();
        },
        open: async (rs: readonly { id: string }[]) => {
          opened.push(...rs.map((r) => r.id));
          return new Set(rs.filter((r) => !failing.has(r.id)).map((r) => r.id));
        },
        posOf: (r: { id: string }) => [r.id],
      };
    }

    it("a row that fails to open takes no place, and no row is opened beyond what the page needs", async () => {
      const w = world();
      const p = await fillPage({ size: 5, from: null, ...w });
      expect(p.shown.map((r) => r.id)).toEqual(["r00", "r01", "r02", "r05", "r06"]);
      expect(w.opened).toEqual(["r00", "r01", "r02", "r03", "r04", "r05", "r06"]);
      expect(p).toMatchObject({ later: true, earlier: false });
    });

    it("the next page starts after the last shown row; the last page says so; walking back gives the earlier page in order", async () => {
      const w = world();
      const p2 = await fillPage({ size: 5, from: { dir: "after", pos: ["r06"] }, ...w });
      expect(p2.shown.map((r) => r.id)).toEqual(["r07", "r08", "r09", "r10", "r11"]);
      expect(p2).toMatchObject({ later: false, earlier: true });
      const back = await fillPage({ size: 5, from: { dir: "before", pos: ["r07"] }, ...w });
      expect(back.shown.map((r) => r.id)).toEqual(["r00", "r01", "r02", "r05", "r06"]);
      expect(back).toMatchObject({ later: true, earlier: false });
    });

    it("an empty permitted set opens nothing", async () => {
      const opened: string[] = [];
      const p = await fillPage({
        size: 25,
        from: null,
        next: async () => [],
        open: async (rs: readonly { id: string }[]) => {
          opened.push(...rs.map((r) => r.id));
          return new Set<string>();
        },
        posOf: (r: { id: string }) => [r.id],
      });
      expect(p).toEqual({ shown: [], later: false, earlier: false });
      expect(opened).toEqual([]);
    });
  });
});
