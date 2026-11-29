// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { safeReturnTo } from "../src/web/signin.js";

const BASE = new URL("http://localhost:3000");

describe("item 12: return_to yields only a same-origin path", () => {
  it.each([
    ["/authorize?x=1", "/authorize?x=1"],
    ["http://localhost:3000/authorize?y=2", "/authorize?y=2"],
    ["http://localhost:3000/", "/"],
    // Absolute URL on our origin whose path starts with "//": the Location would be a network-path reference.
    ["http://localhost:3000//evil.example/x", "/"],
    ["http://localhost:3000///evil.example", "/"],
    ["//evil.example/x", "/"],
    ["/\\evil.example", "/"],
    ["http://localhost:3000/\\evil.example", "/"],
    ["https://evil.example/x", "/"],
    ["http://localhost:3000.evil.example/x", "/"],
    ["javascript:alert(1)", "/"],
    ["/ok\nx", "/"],
    ["", "/"],
    [undefined, "/"],
  ])("%s -> %s", (raw, want) => {
    expect(safeReturnTo(raw, BASE)).toBe(want);
  });

  it("every result is '/' or a path whose Location cannot be read as network-path", () => {
    for (const raw of ["http://localhost:3000//a", "http://localhost:3000/%2F/a", "/a//b", "http://localhost:3000/a"]) {
      const out = safeReturnTo(raw, BASE);
      expect(out.startsWith("//")).toBe(false);
      expect(new URL(out, BASE).origin).toBe(BASE.origin);
    }
  });
});
