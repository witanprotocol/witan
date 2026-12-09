// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Account names of the built-in directory (REQ-PRIN-027): the key form and the creation rules.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
// @ts-expect-error the generator is a plain script with no types
import { parseCaseFolding, render } from "../../../../scripts/gen-casefold.mjs";
import { CASE_FOLDING, CASE_FOLDING_UNICODE_VERSION } from "../../src/accounts/casefold-table.js";
import { checkCreatable, keyForm, MAX_USERNAME_LENGTH, toCasefold, trimWhiteSpace } from "../../src/accounts/name.js";

const U = (...cps: number[]): string => String.fromCodePoint(...cps);
const hex = (s: string): string => Buffer.from(s, "utf8").toString("hex");

describe("key form (REQ-PRIN-027 item 2), known answers of key-management.md section 4.1", () => {
  it("carol, josé, strasse and the pair of ΐ reach the key forms the spec prints", () => {
    expect(hex(keyForm("carol"))).toBe("6361726f6c");
    expect(hex(keyForm("josé"))).toBe("6a6f73c3a9");
    expect(hex(keyForm("strasse"))).toBe("73747261737365");
    expect(hex(keyForm(U(0x390)))).toBe("ce90");
    expect(hex(keyForm(U(0x3aa, 0x301)))).toBe("ce90");
  });

  it("the spellings the spec lists reach one key form each", () => {
    for (const s of ["CAROL", "Carol", U(0xff23, 0xff41, 0xff52, 0xff4f, 0xff4c), " carol ", "ｃａｒｏｌ"]) expect(keyForm(s)).toBe("carol");
    for (const s of ["Jose" + U(0x301), "JOSÉ", "jose" + U(0x301), "José", "JOSE" + U(0x301)]) expect(keyForm(s)).toBe("josé");
    expect(keyForm("Josè")).toBe("josè");
    expect(keyForm("Josè")).not.toBe(keyForm("josé"));
    expect(keyForm("Straße")).toBe("strasse");
    expect(keyForm("STRASSE")).toBe("strasse");
    expect(keyForm("Straße")).toBe(keyForm("strasse"));
  });

  it("trims leading and trailing White_Space only, for U+0020, U+00A0 and U+3000, and never an inner space", () => {
    for (const sp of [U(0x20), U(0xa0), U(0x3000), U(0x2003), "\t", "\n"]) expect(keyForm(`${sp}carol${sp}`)).toBe("carol");
    expect(keyForm(" ca rol ")).toBe("ca rol");
    // eslint-disable-next-line no-irregular-whitespace
    expect(trimWhiteSpace(`  x　 `)).toBe("x");
    expect(trimWhiteSpace("a b")).toBe("a b");
  });

  it("is stable on its own output", () => {
    for (const s of ["Straße", U(0x3aa, 0x301), "ǅ", "ﬃ", "İ", "ΑΣ"]) expect(keyForm(keyForm(s))).toBe(keyForm(s));
  });

  it("folds with the full case folding, not a simple lower-casing", () => {
    expect(toCasefold("ẞ")).toBe("ss");
    expect(toCasefold("ß")).toBe("ss");
    expect(toCasefold("ﬃ")).toBe("ffi");
    expect(toCasefold("İ")).toBe("i" + U(0x307));
    expect(toCasefold("Σ")).toBe("σ");
    expect(toCasefold("ς")).toBe("σ");
    expect("Straße".toLowerCase()).not.toBe(keyForm("Straße"));
  });
});

describe("case folding table", () => {
  const text = readFileSync(new URL("../../../../scripts/data/CaseFolding.txt", import.meta.url), "utf8");

  it("holds every status C and F line of the pinned CaseFolding.txt and nothing else", () => {
    const { entries } = parseCaseFolding(text) as { entries: Array<[number, string]> };
    expect(CASE_FOLDING.length).toBe(entries.length);
    const table = new Map(CASE_FOLDING);
    expect(table.size).toBe(CASE_FOLDING.length);
    for (const [cp, folded] of entries) expect(table.get(cp)).toBe(folded);
    // no line of status S or T leaks in: U+1E9E (S: ẞ -> ß) must fold to "ss" (F), not to "ß"
    expect(table.get(0x1e9e)).toBe("ss");
    expect(table.get(0x49)).toBe("i"); // status T for Turkic is not used
  });

  it("is the output of the checked-in generator", () => {
    const { version, entries } = parseCaseFolding(text);
    const generated = render(version, entries) as string;
    const onDisk = readFileSync(new URL("../../src/accounts/casefold-table.ts", import.meta.url), "utf8");
    expect(onDisk).toBe(generated);
  });

  it("is of the Unicode version of this Node (a Node upgrade is a conscious regeneration)", () => {
    expect(CASE_FOLDING_UNICODE_VERSION).toBe(process.versions.unicode);
  });
});

describe("creation rules (REQ-PRIN-027 item 1)", () => {
  const refused = (name: string): string => {
    const r = checkCreatable(name);
    return r.ok ? "ok" : r.reason;
  };

  it("accepts ordinary names, and stores the name as given in NFC", () => {
    expect(checkCreatable("carol")).toEqual({ ok: true, stored: "carol" });
    expect(checkCreatable("josé")).toEqual({ ok: true, stored: "josé" });
    expect(checkCreatable("jose" + U(0x301))).toEqual({ ok: true, stored: "josé" });
    expect(checkCreatable("Straße")).toEqual({ ok: true, stored: "Straße" });
    expect(checkCreatable("a.b-c_d@e+f")).toEqual({ ok: true, stored: "a.b-c_d@e+f" });
    expect(checkCreatable("田中")).toEqual({ ok: true, stored: "田中" });
  });

  it("refuses with the reason", () => {
    expect(refused("")).toBe("empty");
    expect(refused("a" + U(7))).toBe("control");
    expect(refused("a" + U(0x7f))).toBe("control");
    expect(refused("a" + U(0x85))).toBe("control");
    expect(refused("a" + U(0x202e) + "b")).toBe("bidi");
    expect(refused("a" + U(0x2067) + "b")).toBe("bidi");
    expect(refused("a" + U(0x200f))).toBe("bidi");
    expect(refused("a" + U(0x200b) + "b")).toBe("not_identifier");
    expect(refused("a" + U(0xfeff))).toBe("not_identifier");
    expect(refused("a" + U(0x378))).toBe("unassigned");
    expect(refused("a" + U(0xfdd0))).toBe("unassigned");
    expect(refused(" carol")).toBe("space");
    expect(refused("carol ")).toBe("space");
    expect(refused("ca rol")).toBe("space");
    expect(refused("ca" + U(0xa0) + "rol")).toBe("space");
    expect(refused("ca" + U(0x3000))).toBe("space");
    expect(refused("ｅｒｉｃ")).toBe("compat_variant");
    expect(refused("e" + U(0x2122))).toBe("compat_variant");
    expect(refused("ﬃ")).toBe("compat_variant");
    expect(refused("a" + U(0xd800))).toBe("not_identifier");
    expect(refused("a" + U(0xe000))).toBe("not_identifier");
    expect(refused("a" + U(0x1f600))).toBe("not_identifier");
    expect(refused("a" + U(0x2160))).toBe("compat_variant");
    expect(refused("a" + U(0x1100))).toBe("not_identifier");
    expect(refused("a" + U(0x640))).toBe("not_identifier");
  });

  it("refuses every contextual code point outright, since the rules are not implemented", () => {
    for (const cp of [0x200c, 0x200d, 0xb7, 0x375, 0x30fb, 0x5f3, 0x5f4, 0x660, 0x669, 0x6f0, 0x6f9]) expect(refused("a" + U(cp) + "b")).toBe("context");
  });

  it("refuses a name over the maximum length and accepts one at it", () => {
    expect(MAX_USERNAME_LENGTH).toBe(256);
    expect(refused("a".repeat(MAX_USERNAME_LENGTH + 1))).toBe("too_long");
    expect(refused("a".repeat(MAX_USERNAME_LENGTH))).toBe("ok");
    // REQ-PRIN-027 item 1: code points of the stored NFC form, not UTF-16 units. U+20000 is one code point and two units; a decomposed é is two code
    // points typed and one stored.
    expect(refused(U(0x20000).repeat(MAX_USERNAME_LENGTH))).toBe("ok");
    expect(refused(U(0x20000).repeat(MAX_USERNAME_LENGTH + 1))).toBe("too_long");
    expect(refused(("e" + U(0x301)).repeat(MAX_USERNAME_LENGTH))).toBe("ok");
  });

  it("an accepted name never has a key form that differs from the key form of its stored form", () => {
    for (const n of ["josé", "jose" + U(0x301), "Straße", "ΐ", U(0x3aa, 0x301)]) {
      const r = checkCreatable(n);
      expect(r.ok).toBe(true);
      if (r.ok) expect(keyForm(r.stored)).toBe(keyForm(n));
    }
  });
});
