// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { grep, grepNear } from "../src/grep.js";

const SECRET = "CANARY-F1-BODY";

describe("grep", () => {
  it("finds the string in every encoding the crypto cases name", () => {
    const raw = Buffer.from(`xx ${SECRET} yy`);
    expect(grep(raw, [SECRET])).toEqual([`${SECRET} as raw`]);
    expect(grep(Buffer.concat([Buffer.from("zz"), Buffer.from(SECRET, "utf16le")]), [SECRET])[0]).toContain("utf16le");
    expect(grep(Buffer.from(`q ${Buffer.from(SECRET).toString("hex")} q`), [SECRET])[0]).toContain("hex");
  });

  it("finds base64 and base64url at all three alignments", () => {
    for (const pad of ["", "a", "ab"]) {
      for (const enc of ["base64", "base64url"] as const) {
        const stream = Buffer.from(Buffer.concat([Buffer.from(pad), Buffer.from(SECRET), Buffer.from("tail")]).toString(enc));
        const hits = grep(stream, [SECRET]);
        expect(hits.length, `${enc} with ${pad.length} bytes of lead`).toBeGreaterThan(0);
      }
    }
  });

  it("finds nothing in unrelated bytes and does not match a different canary", () => {
    const noise = Buffer.from("INSERT INTO public.items VALUES ('CANARY-F2-BODY');");
    expect(grep(noise, [SECRET])).toEqual([]);
    expect(grep(Buffer.alloc(4096, 7), [SECRET])).toEqual([]);
  });

  it("grepNear sees two strings only when they are close", () => {
    const stream = Buffer.from(`bobhandle${"-".repeat(40)}ver_123${"x".repeat(5000)}ver_999`);
    expect(grepNear(stream, "bobhandle", "ver_123", 100)).toBe(true);
    expect(grepNear(stream, "bobhandle", "ver_999", 100)).toBe(false);
  });
});
