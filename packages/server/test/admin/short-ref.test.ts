// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The short reference of a group (REQ-ADM-021; plan Task 10): at least 4 characters of lower-case Crockford base32, from the random part of the ID and never
// from a time prefix, longer only where two groups share the prefix.
import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { randomPartBase32, shortRefs, SHORT_REF_MIN } from "../../src/admin/short-ref.js";

describe("group short references", () => {
  it("are 4 lower-case Crockford base32 characters for groups that differ early", () => {
    const ids = Array.from({ length: 20 }, () => randomUUID());
    const refs = shortRefs(ids);
    for (const id of ids) {
      const r = refs.get(id) as string;
      expect(r.length).toBeGreaterThanOrEqual(SHORT_REF_MIN);
      expect(r).toMatch(/^[0-9a-hjkmnp-tv-z]+$/);
      expect(randomPartBase32(id).startsWith(r)).toBe(true);
    }
  });

  it("never come from a time prefix: two version 7 IDs of the same millisecond get different references", () => {
    const time = "0193b4c2-7a10-7";
    const a = `${time}abc-8def-1234567890ab`;
    const b = `${time}abc-8def-f234567890ab`;
    const refs = shortRefs([a, b]);
    expect(refs.get(a)).not.toBe(refs.get(b));
    expect(refs.get(a)).toHaveLength(4);
  });

  it("extend on a collision until the two are told apart, and only those two", () => {
    const a = "11111111-1111-4111-8111-000000000000";
    const b = "22222222-2222-4222-8222-000000000001";
    const c = "33333333-3333-4333-8333-ffffffffffff";
    const refs = shortRefs([a, b, c]);
    expect(refs.get(a)).toHaveLength(10);
    expect(refs.get(b)).toHaveLength(10);
    expect(refs.get(a)).not.toBe(refs.get(b));
    expect(refs.get(c)).toHaveLength(4);
  });
});
