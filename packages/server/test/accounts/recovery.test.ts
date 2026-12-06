// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { lp } from "../../src/crypto/encoding.js";
import { CROCKFORD, RECOVERY_SET_SIZE, hashCode, matchCode, newRecoverySet, normaliseRecoveryCode } from "../../src/accounts/recovery.js";
import { newPersonHandle } from "../../src/directory/builtin.js";

// Recovery codes (REQ-SEC-077 items 1 and 2, REQ-CRYPT-111 item 8). TC-AUTH-038 "recovery code form, hash shape".
describe("recovery codes", () => {
  const handle = newPersonHandle();

  it("a set holds 10 distinct codes of 16 Crockford base32 characters in four groups of four, from 80 random bits each", () => {
    const set = newRecoverySet(handle);
    expect(set.codes).toHaveLength(RECOVERY_SET_SIZE);
    expect(new Set(set.codes).size).toBe(10);
    for (const c of set.codes) expect(c).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}$/);
    expect(set.hashes).toHaveLength(10);
  });

  it("the alphabet is Crockford base32 (no I, L, O or U) and each character carries five bits, so a code carries exactly 80", () => {
    expect(CROCKFORD).toBe("0123456789ABCDEFGHJKMNPQRSTVWXYZ");
    expect(CROCKFORD).toHaveLength(32);
    // Every character of the alphabet appears in a few hundred sets (a biased or truncated mapping would miss one).
    const seen = new Set<string>();
    for (let i = 0; i < 200; i++) for (const c of newRecoverySet(handle).codes.join("")) seen.add(c);
    for (const c of CROCKFORD) expect(seen.has(c), c).toBe(true);
  });

  it("the stored form is SHA-256(lp(label) || lp(person handle) || lp(normalised code)) in hex, and nothing of the code itself", () => {
    const set = newRecoverySet(handle);
    const code = set.codes[0] as string;
    const plain = normaliseRecoveryCode(code) as string;
    const want = createHash("sha256").update(lp("witan/v1/recovery-code")).update(lp(handle)).update(lp(plain)).digest("hex");
    expect(set.hashes[0]).toBe(want);
    expect(hashCode(handle, plain)).toBe(want);
    expect(set.hashes[0]).toMatch(/^[0-9a-f]{64}$/);
    // The same code of another account hashes differently.
    expect(hashCode(newPersonHandle(), plain)).not.toBe(want);
  });

  it("normalises as a person types it: separators and spaces dropped, upper case, I and L read as 1, O as 0; anything else is not a code", () => {
    expect(normaliseRecoveryCode("abcd-efgh-jkmn-pqrs")).toBe("ABCDEFGHJKMNPQRS");
    expect(normaliseRecoveryCode(" ABCD EFGH JKMN PQRS ")).toBe("ABCDEFGHJKMNPQRS");
    expect(normaliseRecoveryCode("0123-4567-89AB-CDEF")).toBe("0123456789ABCDEF");
    expect(normaliseRecoveryCode("oiL1-0123-4567-89AB")).toBe("01110123456789AB");
    expect(normaliseRecoveryCode("ABCD-EFGH-JKMN-PQR")).toBeNull(); // 15 characters
    expect(normaliseRecoveryCode("ABCD-EFGH-JKMN-PQRSS")).toBeNull(); // 17
    expect(normaliseRecoveryCode("ABCD-EFGH-JKMN-PQRU")).toBeNull(); // U is not in the alphabet
    expect(normaliseRecoveryCode("")).toBeNull();
    expect(normaliseRecoveryCode("ABCD-EFGH-JKMN-PQR\u0000")).toBeNull();
  });

  it("matches a presented code against every unused hash and says which one; a wrong or malformed code matches none", () => {
    const set = newRecoverySet(handle);
    for (const [i, code] of set.codes.entries()) expect(matchCode(set.hashes, handle, code), code).toBe(i);
    // As typed with confusables.
    const typed = (set.codes[3] as string).toLowerCase().replace(/1/g, "l").replace(/0/g, "o").replace(/-/g, " ");
    expect(matchCode(set.hashes, handle, typed)).toBe(3);
    expect(matchCode(set.hashes, handle, "0000-0000-0000-0000")).toBe(-1);
    expect(matchCode(set.hashes, handle, "not a code")).toBe(-1);
    expect(matchCode([], handle, set.codes[0] as string)).toBe(-1);
    // Another account's hashes never match.
    expect(matchCode(set.hashes, newPersonHandle(), set.codes[0] as string)).toBe(-1);
  });

  it("two sets share no code", () => {
    const a = newRecoverySet(handle);
    const b = newRecoverySet(handle);
    expect(a.codes.filter((c) => b.codes.includes(c))).toEqual([]);
  });
});
