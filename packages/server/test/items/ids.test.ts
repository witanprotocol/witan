// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { ID_PREFIXES, mintId } from "../../src/ids.js";

describe("mintId (REQ-ITEM-003, REQ-CRYPT-015)", () => {
  it("is the prefix plus 26 lower-case Crockford base32 characters", () => {
    for (const p of Object.values(ID_PREFIXES)) expect(mintId(p)).toMatch(new RegExp(`^${p}[0-9a-hjkmnp-tv-z]{26}$`));
  });

  it("carries at least 122 random bits: 26 characters of 5 bits, all drawn fresh", () => {
    const ids = new Set(Array.from({ length: 2000 }, () => mintId("sc_")));
    expect(ids.size).toBe(2000);
    // Each of the 26 positions takes many values (a counter or a time prefix would leave leading positions constant).
    for (let i = 3; i < 29; i++) expect(new Set([...ids].map((id) => id[i])).size).toBeGreaterThan(20);
  });
});
