// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { KeptSearches, MAX_SEARCHES_PER_SESSION, SEARCH_TTL_MS } from "../../src/web/kept-searches.js";

// How long the server keeps the text of a search (decision #381). What a page shows for a key it does not keep is in `brain.test.ts`.
describe("kept searches", () => {
  let now = 0;
  const store = () => new KeptSearches({ now: () => new Date(now) });

  it("gives a text back under its random key to the session that sent it alone, until the session ends", () => {
    const s = store();
    const key = s.keep("a", { q: "zebra", scope: "mine" });
    expect(key).toMatch(/^[a-z0-9]{26}$/);
    expect(s.keep("a", { q: "zebra", scope: "mine" })).not.toBe(key);
    expect([s.get("a", key), s.get("b", key), s.get("a", "x")]).toEqual([{ q: "zebra", scope: "mine" }, null, null]);
    s.dropSessions(["a"]);
    expect([s.get("a", key), s.size]).toEqual([null, 0]);
  });

  it("forgets after 15 minutes from the search, however often it was shown, and without a new search", () => {
    const s = store();
    const key = s.keep("a", { q: "zebra", scope: "" });
    now += SEARCH_TTL_MS - 1;
    s.prune();
    expect(s.get("a", key)?.q).toBe("zebra");
    now += 1;
    expect([s.get("a", key), s.size]).toEqual([null, 1]);
    s.prune();
    expect(s.size).toBe(0);
  });

  it("keeps the last 20 of a session", () => {
    const s = store();
    const other = s.keep("b", { q: "other", scope: "" });
    const keys = Array.from({ length: MAX_SEARCHES_PER_SESSION + 2 }, (_, i) => s.keep("a", { q: `q${i}`, scope: "" }));
    expect(keys.map((k) => s.get("a", k)?.q).filter((q) => q !== undefined)).toEqual(keys.slice(2).map((_, i) => `q${i + 2}`));
    expect(s.get("b", other)?.q).toBe("other");
  });
});
