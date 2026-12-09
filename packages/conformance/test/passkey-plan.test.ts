// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { planSpread } from "../src/passkey-plan.js";

describe("planSpread (TC-AUTH-040 (l): S failed assertions over attempts of at most A - 1)", () => {
  it("fills attempts to A - 1 and ends with the remainder", () => {
    expect(planSpread({ S: 7, A: 4 })).toEqual([3, 3, 1]);
    expect(planSpread({ S: 6, A: 4 })).toEqual([3, 3]);
    expect(planSpread({ S: 2, A: 4 })).toEqual([2]);
  });
  it("keeps one open attempt free for the final correct assertion when the server declares a bound", () => {
    expect(planSpread({ S: 8, A: 3, openBound: 5 })).toEqual([2, 2, 2, 2]);
    expect(() => planSpread({ S: 10, A: 3, openBound: 5 })).toThrow(/5 open/);
  });
  it("where A is 1, one failed assertion per attempt: a refused attempt is used up, so none stays open and the bound does not limit the spread", () => {
    expect(planSpread({ S: 3, A: 1 })).toEqual([1, 1, 1]);
    expect(planSpread({ S: 8, A: 1, openBound: 5 })).toEqual([1, 1, 1, 1, 1, 1, 1, 1]);
  });
  it("refuses an A below 1 (no attempt holds an assertion) and needs no attempt for S of 0", () => {
    expect(() => planSpread({ S: 3, A: 0 })).toThrow(/A of 0/);
    expect(planSpread({ S: 0, A: 3 })).toEqual([]);
  });
  it("is the same sum with one failure fewer", () => {
    for (const S of [4, 5, 6, 9]) expect(planSpread({ S: S - 1, A: 3 }).reduce((x, y) => x + y, 0)).toBe(S - 1);
  });
});
