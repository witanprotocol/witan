// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { KeptHeadInvalid, parseKeptHead, readKeptHeads } from "../../src/audit/kept-heads.js";

const good = { org_id: "org_01HZ", seq: 12, epoch: 1, mac: "ab".repeat(32), time: "2026-12-01T10:00:12.000Z" };

describe("kept heads (REQ-AUD-044, 045)", () => {
  it("reads a ChainHead exactly as the head command prints it", () => {
    expect(parseKeptHead(JSON.stringify(good))).toEqual(good);
    expect(parseKeptHead(`${JSON.stringify(good, null, 2)}\n`)).toEqual(good);
  });

  const bad: Array<[string, unknown]> = [
    ["a missing field", { ...good, time: undefined }],
    ["an extra field", { ...good, note: "x" }],
    ["a seq of 0", { ...good, seq: 0 }],
    ["a fractional seq", { ...good, seq: 1.5 }],
    ["a seq that is text", { ...good, seq: "12" }],
    ["an epoch of 0", { ...good, epoch: 0 }],
    ["a MAC of upper case hex", { ...good, mac: "AB".repeat(32) }],
    ["a MAC of 63 characters", { ...good, mac: "a".repeat(63) }],
    ["a time without milliseconds", { ...good, time: "2026-12-01T10:00:12Z" }],
    ["an org ID that is empty", { ...good, org_id: "" }],
    ["an array", [good]],
    ["null", null],
  ];
  for (const [name, value] of bad) {
    it(`refuses ${name}`, () => {
      expect(() => parseKeptHead(JSON.stringify(value))).toThrow(KeptHeadInvalid);
    });
  }

  it("refuses text that is not JSON, naming the condition and quoting none of the text", () => {
    try {
      parseKeptHead("not json CANARY-TEXT");
      throw new Error("did not refuse");
    } catch (e) {
      expect(e).toBeInstanceOf(KeptHeadInvalid);
      expect((e as Error).message).not.toContain("CANARY-TEXT");
    }
  });

  it("reads files in order, and names the file and the failed condition when one is bad", () => {
    const dir = mkdtempSync(join(tmpdir(), "witan-heads-"));
    try {
      const a = join(dir, "a.json");
      const b = join(dir, "b.json");
      const c = join(dir, "c.json");
      writeFileSync(a, JSON.stringify(good));
      writeFileSync(b, JSON.stringify({ ...good, seq: 7 }));
      writeFileSync(c, "{}");
      expect(readKeptHeads([a, b]).map((h) => h.seq)).toEqual([12, 7]);
      expect(() => readKeptHeads([a, c])).toThrow(/c\.json: not a chain head/);
      expect(() => readKeptHeads([join(dir, "missing.json")])).toThrow(KeptHeadInvalid);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
