// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { canonicalScopeIds, InvalidCursor, openCursor, sealCursor, type CursorBinding } from "../../src/search/cursor.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

// Pagination cursors (Task 6; REQ-RET-008, 013, REQ-AUTHZ-038, REQ-CRYPT-025).
describe("search cursor", () => {
  let k: Keyed;
  beforeAll(async () => {
    k = await startKeyed();
  });
  afterAll(async () => {
    await k.stop();
  });

  /** Moves the clock in steps of at most 10 minutes and lets the key service run its re-check, as its timer would. */
  async function advance(minutes: number): Promise<void> {
    for (let left = minutes; left > 0; left -= 10) {
      k.clock.advanceMinutes(Math.min(10, left));
      await k.keys.tick();
    }
  }
  const binding = (over: Partial<CursorBinding> = {}): CursorBinding => ({ person: "p_alice", agent: "agent-a", query: "quarterly plan", scopeIds: null, ...over });
  const pos = { score: "1234567", versionId: "iv_abc" };
  const seal = (b = binding()) => sealCursor(k.keys, k.clock, b, pos);
  const open = (token: string, b = binding()) => openCursor(k.keys, k.clock, b, token);

  it("round-trips the position and is opaque", () => {
    const token = seal();
    expect(open(token)).toEqual(pos);
    expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(token).not.toContain("iv_abc");
  });

  it("gives the one fixed refusal for garbage, an altered token, another person, another agent, another query and another scope set", () => {
    const token = seal();
    const altered = token.slice(0, -4) + (token.endsWith("AAAA") ? "BBBB" : "AAAA");
    const failures = [
      () => open("not a cursor"),
      () => open(""),
      () => open(altered),
      () => open(token, binding({ person: "p_bob" })),
      () => open(token, binding({ agent: "agent-b" })),
      () => open(token, binding({ query: "another query" })),
      () => open(token, binding({ scopeIds: ["sc_a"] })),
    ];
    const messages = failures.map((f) => {
      try {
        f();
        return "no error";
      } catch (e) {
        expect(e).toBeInstanceOf(InvalidCursor);
        return (e as Error).message;
      }
    });
    expect(new Set(messages).size).toBe(1);
    expect(messages[0]).not.toBe("no error");
  });

  it("is bound to the set of scope_ids in any order and with repeats, and not to an absent or different set", () => {
    const token = seal(binding({ scopeIds: ["sc_b", "sc_a"] }));
    expect(open(token, binding({ scopeIds: ["sc_a", "sc_b", "sc_a"] }))).toEqual(pos);
    expect(() => open(token, binding({ scopeIds: ["sc_a"] }))).toThrow(InvalidCursor);
    expect(() => open(token, binding({ scopeIds: null }))).toThrow(InvalidCursor);
    expect(() => open(seal(binding({ scopeIds: null })), binding({ scopeIds: [] }))).toThrow(InvalidCursor);
    expect(canonicalScopeIds(["b", "a", "b"])).toEqual(["a", "b"]);
  });

  it("stops working after 15 minutes", async () => {
    const token = seal();
    await advance(14);
    expect(open(token)).toEqual(pos);
    await advance(2);
    expect(() => open(token)).toThrow(InvalidCursor);
  });

  it("issued just before midnight still works just after it, within the 15 minutes; the day key is read from the sealed header", async () => {
    const base = k.clock.now();
    const midnight = Date.UTC(base.getUTCFullYear(), base.getUTCMonth(), base.getUTCDate() + 1);
    await advance((midnight - base.getTime()) / 60_000 - 5); // 23:55
    const token = seal();
    await advance(10); // 00:05
    expect(open(token)).toEqual(pos);
  });

  it("a cursor from two days ago is refused even when its own expiry has not passed: only today and yesterday are accepted", () => {
    // The key for two days ago is derived from the same org key, so it can be sealed now; the day check is what refuses it.
    const twoDaysAgo = { now: () => new Date(k.clock.now().getTime() - 2 * 86_400_000) };
    const token = sealCursor(k.keys, twoDaysAgo, binding(), pos, 3 * 86_400_000);
    expect(() => open(token)).toThrow(InvalidCursor);
  });
});
