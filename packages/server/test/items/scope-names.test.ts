// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { assertScopeNameAllowed, foldName, ReservedScopeName } from "../../src/items/scope-names.js";

// REQ-ITEM-014: no org or group scope may be named `Private` after NFKC and full case folding; SHOULD also refuse its confusable skeleton.
describe("reserved scope name", () => {
  it.each(["Private", "PRIVATE", "private", "pRiVaTe", "Ｐｒｉｖａｔｅ", "ＰＲＩＶＡＴＥ"])("refuses %s", (n) => {
    expect(() => assertScopeNameAllowed(n)).toThrow(ReservedScopeName);
  });

  it("refuses a Cyrillic look-alike (р and а are not the Latin letters)", () => {
    expect(() => assertScopeNameAllowed("рrivate")).toThrow(ReservedScopeName); // р
    expect(() => assertScopeNameAllowed("Privаte")).toThrow(ReservedScopeName); // а
    expect(() => assertScopeNameAllowed("Ргіvаtе")).toThrow(ReservedScopeName); // Р г і а е
  });

  it("refuses styled Latin letters (NFKC) and the folding applies full case mappings", () => {
    expect(() => assertScopeNameAllowed("Priva\u{1D5CD}e")).toThrow(ReservedScopeName); // mathematical sans-serif t
    expect(foldName("Stra\u00dfe")).toBe("strasse"); // sharp s folds to ss: toLowerCase alone would keep it
  });

  it("accepts ordinary names, including ones that contain the word", () => {
    for (const n of ["Organisation", "Finance", "Private projects", "Privateer", "Engineering (private)"]) {
      expect(() => assertScopeNameAllowed(n)).not.toThrow();
    }
  });

  it("refuses an empty or over-long name", () => {
    expect(() => assertScopeNameAllowed("")).toThrow(/name/);
    expect(() => assertScopeNameAllowed("x".repeat(201))).toThrow(/name/);
  });
});
