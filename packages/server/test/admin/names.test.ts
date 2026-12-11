// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Group and scope names before sealing (REQ-PRIN-033 item 2, REQ-ITEM-014; plan Task 10): Cc, bidirectional formatting and default-ignorable code points
// removed, NFC, spaces allowed, empty refused; a scope is never called Private.
import { describe, expect, it } from "vitest";
import { keyForm } from "../../src/accounts/name.js";
import { checkGroupName, checkScopeName, cleanName } from "../../src/admin/names.js";
import { cleanDescription } from "../../src/admin/scopes.js";

describe("group and scope names", () => {
  it("removes control, bidirectional and default-ignorable code points, keeps spaces and normalises to NFC", () => {
    expect(cleanName("  Sales\u0007 team‮​ ")).toBe("Sales team");
    expect(cleanName("Café")).toBe("Café");
    expect(cleanName("A⁦B⁩")).toBe("AB");
  });

  it("refuses a name that is empty after the removals", () => {
    expect(checkGroupName("​‮ ")).toEqual({ ok: false, key: "name_empty" });
    expect(checkScopeName("")).toEqual({ ok: false, key: "name_empty" });
    expect(checkGroupName(" Ops ")).toEqual({ ok: true, name: "Ops" });
  });

  it("a scope is never called Private, in any case or look-alike letters", () => {
    for (const n of ["Private", "PRIVATE", "рrivate"]) expect(checkScopeName(n)).toEqual({ ok: false, key: "name_reserved" });
  });

  it("a group or scope name is at most 200 characters, and a longer one is called too long (Quinn Q6)", () => {
    expect(checkScopeName("x".repeat(200))).toEqual({ ok: true, name: "x".repeat(200) });
    expect(checkScopeName("x".repeat(201))).toEqual({ ok: false, key: "name_too_long" });
    expect(checkGroupName("x".repeat(200))).toEqual({ ok: true, name: "x".repeat(200) });
    expect(checkGroupName("x".repeat(201))).toEqual({ ok: false, key: "name_too_long" });
    expect(checkGroupName("x".repeat(20_000))).toEqual({ ok: false, key: "name_too_long" });
    // Code points of the cleaned NFC form (decision #295), not UTF-16 units: U+20000 is two units.
    const wide = String.fromCodePoint(0x20000);
    expect(checkGroupName(wide.repeat(200))).toEqual({ ok: true, name: wide.repeat(200) });
    expect(checkScopeName(wide.repeat(200))).toEqual({ ok: true, name: wide.repeat(200) });
    expect(checkScopeName(wide.repeat(201))).toEqual({ ok: false, key: "name_too_long" });
    expect(checkGroupName("e\u0301".repeat(200))).toEqual({ ok: true, name: "\u00e9".repeat(200) });
  });

  it("two names are the same name when their key forms are equal", () => {
    expect(keyForm(cleanName("Sales"))).toBe(keyForm(cleanName("SALES")));
    expect(keyForm(cleanName("Straße"))).toBe(keyForm(cleanName("STRASSE")));
  });

  it("a description keeps its line breaks and is no description when empty", () => {
    expect(cleanDescription(" First line\nsecond‮ line ")).toBe("First line\nsecond line");
    expect(cleanDescription(" ​ ")).toBeNull();
  });
});
