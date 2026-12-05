// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { lp } from "../../src/crypto/encoding.js";
import { formatTime, recordMacInput, type AuditRecord } from "../../src/audit/record.js";
import { GENESIS, computeMac, floorTag, floorTagInput, macEquals, startMarkerTag, startMarkerTagInput } from "../../src/audit/mac.js";

const hex = (s: string) => Buffer.from(s, "hex");
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

// The vector of REQ-AUD-030: the audit MAC subkey is the bytes 0 to 31, the previous MAC is the head at seq 41 of the verify example.
const MAC_KEY = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const PREV_MAC = hex("4a7d10c9e2b85f36a01e9c4d72b3f85e60c1d9a2b7e43f08c5d6a91b2e7f3c40");
const ORG_ID = "org_fsyfvym4aeexzp3yjhbd658vnf";
const RECORD_MAC = "0a34d20a897a4ce4c0b6b93d120e8a116f1af66caf9b482bfac50a6e38018359";

function exampleRecord(): AuditRecord {
  const j = JSON.parse(readFileSync(new URL("../../../../schemas/examples/audit-record.example.json", import.meta.url), "utf8")) as Record<string, unknown>;
  return {
    org_id: j.org_id as string,
    seq: j.seq as number,
    epoch: j.epoch as number,
    time: j.time as string,
    action_id: j.action_id as string,
    actor_kind: j.actor_kind as AuditRecord["actor_kind"],
    actor: (j.actor as string | undefined) ?? "",
    agent: (j.agent as string | undefined) ?? "",
    action: j.action as string,
    refs: (j.refs as { type: string; id: string; role?: string }[]).map((r) => ({ type: r.type, id: r.id, role: r.role ?? "" })) as AuditRecord["refs"],
    attrs: j.attrs as Record<string, string>,
    counts: j.counts as Record<string, number>,
    trace_id: (j.trace_id as string | undefined) ?? "",
    detail: null,
  };
}

describe("record MAC (REQ-AUD-030 known answer)", () => {
  it("builds the 375 byte input and the MAC of the spec", () => {
    const input = recordMacInput(exampleRecord(), PREV_MAC);
    expect(input.length).toBe(375);
    expect(sha(input)).toBe("f3235ab6ed92e4f9a75aba8d8654c1a6eb7ace21c898a378fe802d18198dd137");
    expect(computeMac(MAC_KEY, input).toString("hex")).toBe(RECORD_MAC);
  });

  it("is not the MAC of an implementation that leaves out the outer lp of items 12 to 14", () => {
    const wrong = "a0165dc99656192a6256dc22309fde1e4229571dfa234e66b1573d96984e30ff";
    const mac = computeMac(MAC_KEY, recordMacInput(exampleRecord(), PREV_MAC)).toString("hex");
    expect(mac).not.toBe(wrong);
  });

  it("the genesis value is 32 zero bytes and seq 1 chains to it", () => {
    expect(GENESIS).toEqual(Buffer.alloc(32));
    const input = recordMacInput({ ...exampleRecord(), seq: 1 }, GENESIS);
    expect(input.subarray(input.length - 36)).toEqual(lp(GENESIS));
  });

  it("two records that differ in any field give different inputs", () => {
    const base = recordMacInput(exampleRecord(), PREV_MAC);
    const variants: Partial<AuditRecord>[] = [
      { seq: 43 },
      { epoch: 2 },
      { action_id: "act_other" },
      { actor_kind: "system" },
      { actor: "usr_other" },
      { agent: "client-1" },
      { action: "factor.remove" },
      { trace_id: "0".repeat(31) + "1" },
      { detail: Buffer.from([1]) },
      { attrs: { kind: "passkey" } },
      { counts: { n: 1 } },
      { time: "2026-12-04T09:58:02.418Z" },
      { org_id: "org_other" },
    ];
    for (const v of variants) expect(recordMacInput({ ...exampleRecord(), ...v }, PREV_MAC).equals(base)).toBe(false);
    expect(recordMacInput(exampleRecord(), Buffer.alloc(32, 1)).equals(base)).toBe(false);
  });

  it("a null detail and an empty detail give the same input (lp of the empty string)", () => {
    const a = recordMacInput({ ...exampleRecord(), detail: null }, PREV_MAC);
    const b = recordMacInput({ ...exampleRecord(), detail: Buffer.alloc(0) }, PREV_MAC);
    expect(a.equals(b)).toBe(true);
  });

  it("orders attributes by the UTF-8 bytes of the key, not by UTF-16 code units", () => {
    const hi = "\u{1F600}"; // UTF-8 F0 9F 98 80, UTF-16 D83D DE00
    const lo = "～"; // UTF-8 EF BD 9E, UTF-16 FF5E
    expect([hi, lo].sort()[0]).toBe(hi); // by UTF-16 units the emoji sorts first
    const a = recordMacInput({ ...exampleRecord(), attrs: { [hi]: "x", [lo]: "y" } }, PREV_MAC);
    const b = recordMacInput({ ...exampleRecord(), attrs: { [lo]: "y", [hi]: "x" } }, PREV_MAC);
    expect(a.equals(b)).toBe(true);
    const bytesLo = Buffer.from(lo);
    const bytesHi = Buffer.from(hi);
    expect(a.indexOf(bytesLo)).toBeGreaterThan(-1);
    expect(a.indexOf(bytesLo)).toBeLessThan(a.indexOf(bytesHi)); // by bytes U+FF5E comes first
  });

  it("orders counts the same way", () => {
    const a = recordMacInput({ ...exampleRecord(), counts: { b: 1, a: 2 } }, PREV_MAC);
    const b = recordMacInput({ ...exampleRecord(), counts: { a: 2, b: 1 } }, PREV_MAC);
    expect(a.equals(b)).toBe(true);
  });

  it("refs keep their stored order", () => {
    const rec = exampleRecord();
    const swapped = { ...rec, refs: [...rec.refs].reverse() };
    expect(recordMacInput(swapped, PREV_MAC).equals(recordMacInput(rec, PREV_MAC))).toBe(false);
  });

  it("formatTime gives exactly three fractional digits in UTC", () => {
    expect(formatTime(new Date("2026-12-04T09:58:02.000Z"))).toBe("2026-12-04T09:58:02.000Z");
    expect(formatTime(new Date("2026-12-04T09:58:02.999Z"))).toBe("2026-12-04T09:58:02.999Z");
    expect(formatTime(new Date("2026-12-04T09:58:02.417Z"))).toBe("2026-12-04T09:58:02.417Z");
    expect(() => formatTime(new Date(Number.NaN))).toThrow();
  });
});

describe("chain floor tag (REQ-AUD-032 known answer)", () => {
  it("is 100 bytes with the SHA-256 and tag of the spec", () => {
    const input = floorTagInput(ORG_ID, 42, hex(RECORD_MAC));
    expect(input.length).toBe(100);
    expect(sha(input)).toBe("f48d90732eaff0c855880d8ed2fe555fb96eefb0acadc3219a9aa23577ead922");
    expect(floorTag(MAC_KEY, ORG_ID, 42, hex(RECORD_MAC)).toString("hex")).toBe("2425c0a2c3ac366590804e6e077514e3a20e89570e27edea1333dc34318a098e");
  });

  it("is not the tag of a MAC written as hexadecimal text or of a seq written as an 8 byte integer", () => {
    const tag = floorTag(MAC_KEY, ORG_ID, 42, hex(RECORD_MAC)).toString("hex");
    expect(tag).not.toBe("c2fc26b16125ae001a64de19bb99b3926f8b23ea6f8c1975eff36dad61684dc3");
    expect(tag).not.toBe("59b69ed6ee21fb100dbbca5300d647145344388f95496593bf3762cdbbf5722e");
  });

  it("refuses a MAC that is not 32 bytes and a seq below 1", () => {
    expect(() => floorTag(MAC_KEY, ORG_ID, 42, Buffer.alloc(31))).toThrow();
    expect(() => floorTag(MAC_KEY, ORG_ID, 0, hex(RECORD_MAC))).toThrow();
  });
});

describe("start marker tag (REQ-AUD-025 known answer)", () => {
  it("is 66 bytes with the SHA-256 and tag of the spec", () => {
    const input = startMarkerTagInput(ORG_ID);
    expect(input.length).toBe(66);
    expect(sha(input)).toBe("76b7ff5dceeed601aeb22a252e141490d7d2c69033e8f45e76da35b8568271c2");
    expect(startMarkerTag(MAC_KEY, ORG_ID).toString("hex")).toBe("0bfe1b9c021514c0a21760f1a29a77fbfb84725cc71ed62ce0a1ff3bb7753c95");
  });
});

describe("constant-time compare", () => {
  it("compares equal values, unequal values and different lengths", () => {
    expect(macEquals(Buffer.alloc(32, 1), Buffer.alloc(32, 1))).toBe(true);
    expect(macEquals(Buffer.alloc(32, 1), Buffer.alloc(32, 2))).toBe(false);
    expect(macEquals(Buffer.alloc(32, 1), Buffer.alloc(31, 1))).toBe(false);
  });
});
