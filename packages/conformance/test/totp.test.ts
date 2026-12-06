// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { base32Decode, base32Encode, codeForStep, hotp, otpauthUris, parseOtpauth, stepOf, totpAt } from "../src/totp.js";

describe("hotp (RFC 4226 appendix D)", () => {
  it("matches the ten published values for the key 12345678901234567890", () => {
    const key = Buffer.from("12345678901234567890");
    const want = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
    expect(want.map((_, i) => hotp(key, BigInt(i)))).toEqual(want);
  });
});

describe("totp (RFC 6238 appendix B)", () => {
  const sha1 = Buffer.from("12345678901234567890");
  const sha256 = Buffer.from("12345678901234567890123456789012");
  const sha512 = Buffer.from("1234567890123456789012345678901234567890123456789012345678901234");
  const rows: [number, string, string, string][] = [
    [59, "94287082", "46119246", "90693936"],
    [1111111109, "07081804", "68084774", "25091201"],
    [1111111111, "14050471", "67062674", "99943326"],
    [1234567890, "89005924", "91819424", "93441116"],
    [2000000000, "69279037", "90698825", "38618901"],
    [20000000000, "65353130", "77737706", "47863826"],
  ];
  it.each(rows)("at %i seconds, for SHA-1, SHA-256 and SHA-512", (t, a, b, c) => {
    expect(codeForStep(sha1, stepOf(t * 1000), 8, "sha1")).toBe(a);
    expect(codeForStep(sha256, stepOf(t * 1000), 8, "sha256")).toBe(b);
    expect(codeForStep(sha512, stepOf(t * 1000), 8, "sha512")).toBe(c);
  });
  it("shifts by whole steps and keeps six digits", () => {
    const at = new Date("2026-12-05T10:00:10Z");
    expect(totpAt(sha1, at, 1)).toBe(codeForStep(sha1, stepOf(at) + 1));
    expect(totpAt(sha1, at)).toMatch(/^\d{6}$/);
    expect(totpAt(sha1, at, -2)).not.toBe(totpAt(sha1, at, 2));
  });
});

describe("base32 (RFC 4648 section 10) and the otpauth URI", () => {
  const vectors: [string, string][] = [["", ""], ["f", "MY======"], ["fo", "MZXQ===="], ["foo", "MZXW6==="], ["foob", "MZXW6YQ="], ["fooba", "MZXW6YTB"], ["foobar", "MZXW6YTBOI======"]];
  it.each(vectors)("encodes %j as %s and back", (plain, enc) => {
    expect(base32Encode(Buffer.from(plain))).toBe(enc);
    expect(base32Encode(Buffer.from(plain), false)).toBe(enc.replace(/=+$/, ""));
    expect(base32Decode(enc).toString()).toBe(plain);
    expect(base32Decode(enc.toLowerCase().replace(/=+$/, "")).toString()).toBe(plain);
  });
  it("round-trips random secrets of the sizes the server may use", () => {
    for (const n of [10, 20, 32]) {
      const b = Buffer.from(Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff));
      expect(base32Decode(base32Encode(b))).toEqual(b);
    }
  });
  it("reads secret, issuer, account and the parameters the URI names or leaves at their defaults", () => {
    const named = parseOtpauth("otpauth://totp/Witan:erin?secret=MZXW6YTBOI&issuer=Witan&algorithm=SHA1&digits=6&period=30");
    expect(named).toMatchObject({ issuer: "Witan", account: "erin", algorithm: "SHA1", digits: 6, period: 30 });
    expect(named.secret.toString()).toBe("foobar");
    const bare = parseOtpauth("otpauth://totp/Witan%3Aerin?secret=MZXW6YTBOI");
    expect(bare).toMatchObject({ issuer: "Witan", account: "erin", algorithm: undefined, digits: undefined, period: undefined });
    expect(() => parseOtpauth("otpauth://totp/x")).toThrow(/no secret/);
    expect(() => parseOtpauth("https://x/y")).toThrow(/not an otpauth/);
  });
  it("finds the URI in page text, also when the page escaped its ampersands", () => {
    const html = `<p>Scan or enter <code>otpauth://totp/Witan:erin?secret=MZXW6YTBOI&amp;issuer=Witan</code></p>`;
    expect(otpauthUris(html)).toEqual(["otpauth://totp/Witan:erin?secret=MZXW6YTBOI&issuer=Witan"]);
  });
});
