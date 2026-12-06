// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The built-in lookup entry and the unknown-name counter key (REQ-CRYPT-111 items 2 and 3), against the known-answer vector of key-management.md.
import { createSecretKey } from "node:crypto";
import { describe, expect, it } from "vitest";
import { keyForm } from "../../src/accounts/name.js";
import { KeyService } from "../../src/crypto/key-service.js";
import type { KeyringStore, OrgKeyRecord } from "../../src/keyring/store.js";
import { ManualClock } from "../helpers/keys.js";

// The vector of section 4.1: the org key is the bytes 32 to 63, the org ID and org key version 1.
const ORG_KEY = Buffer.from(Array.from({ length: 32 }, (_, i) => 32 + i));
const ORG_ID = "org_fsyfvym4aeexzp3yjhbd658vnf";

function service(): KeyService {
  const ks = new KeyService({ clock: new ManualClock(), provider: {} as never, kekFile: "none", log: () => undefined, ring: {} as KeyringStore, readOrgId: async () => ORG_ID });
  ks.adopt({ kind: "ready", orgKey: createSecretKey(ORG_KEY), record: { version: 1, orgId: ORG_ID } as OrgKeyRecord }, ORG_ID);
  return ks;
}

describe("built-in lookup entries (REQ-CRYPT-111 items 2 and 3), known answers", () => {
  const ks = service();

  it("the lookup key is the one the spec prints", () => {
    expect(ks.lookupKey().export().toString("hex")).toBe("8e274e46aec33f50f884761442e75bacda6105626d8ff9347d1a10eeb73498a8");
  });

  const cases: Array<[string, string, string, string]> = [
    ["carol", "6361726f6c", "f233364bf158a163dcbe6b8a18d68248e881c30d971727f2dd96856baed3e402", "41c796144f3d4f108a66646cc37cc78e11b42c2624b2835a13197b244b8f7b4c"],
    ["josé", "6a6f73c3a9", "8d8f00a3705ef8c9549f761474b9f9a3c5d502ffaa5e8f8fe038886809328ed0", "c86d7afdf47bbb81c563f482e9a7e81e4fc5f2c9ff145159ebce59606b3e4980"],
    ["strasse", "73747261737365", "8470727602817326fa94de0aa7be70a25fc99509b75e3acbd05a677ca07e84ba", "668884b31dadb6e413bf204187ba66f86ea0c76f9c1136a3fdc57a6b15928ebb"],
    ["ΐ", "ce90", "9e2dc44a84a08ddc9ea8212baef6814576e5969b6875902ef5595efab3121fca", "a4a6397aa85188f33d592969e8105dd2b63cccbe2ebfc267aed95317e376de22"],
  ];
  for (const [form, utf8, entry, counter] of cases) {
    it(`the key form ${utf8} gives the spec's entry and counter key`, () => {
      expect(Buffer.from(form, "utf8").toString("hex")).toBe(utf8);
      expect(ks.builtinNameMac(form).toString("hex")).toBe(entry);
      expect(ks.guardMac(form)).toBe(counter);
      // the two labels never give one value for one form
      expect(entry).not.toBe(counter);
    });
  }

  it("typed spellings reach the entry of their key form, including the pair of U+0390", () => {
    const carol = ks.builtinNameMac("carol").toString("hex");
    for (const typed of ["CAROL", "Carol", " carol ", "ｃａｒｏｌ"]) expect(ks.builtinNameMac(keyForm(typed)).toString("hex")).toBe(carol);
    const pair = "9e2dc44a84a08ddc9ea8212baef6814576e5969b6875902ef5595efab3121fca";
    expect(ks.builtinNameMac(keyForm("ΐ")).toString("hex")).toBe(pair);
    expect(ks.builtinNameMac(keyForm("Ϊ́")).toString("hex")).toBe(pair);
    expect(ks.builtinNameMac(keyForm("Straße")).toString("hex")).toBe("8470727602817326fa94de0aa7be70a25fc99509b75e3acbd05a677ca07e84ba");
  });

  it("an entry is 32 bytes and the counter key is its 64 hex digits", () => {
    expect(ks.builtinNameMac("x")).toHaveLength(32);
    expect(ks.guardMac("x")).toMatch(/^[0-9a-f]{64}$/);
  });
});
