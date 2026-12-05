// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The harness's own TOTP (RFC 6238 over RFC 4226), written from the RFCs and not from the server: it plays the
// authenticator app of the second-factor fixture (spec/security/conformance-cases.md section 1). Codes are computed
// against the server clock as the test seam sets it, so the caller passes that clock, never `Date.now()` by itself.
import { createHmac } from "node:crypto";

export const STEP_SECONDS = 30;

/** RFC 4226 section 5.3 dynamic truncation. `algorithm` is `sha1` for the server's factors; the others exist for the RFC 6238 appendix B vectors. */
export function hotp(secret: Buffer, counter: bigint, digits = 6, algorithm: "sha1" | "sha256" | "sha512" = "sha1"): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(counter);
  const h = createHmac(algorithm, secret).update(msg).digest();
  const o = (h[h.length - 1] as number) & 0x0f;
  const bin = (((h[o] as number) & 0x7f) << 24) | ((h[o + 1] as number) << 16) | ((h[o + 2] as number) << 8) | (h[o + 3] as number);
  return String(bin % 10 ** digits).padStart(digits, "0");
}

/** The time step a clock reading falls in. */
export const stepOf = (at: Date | number, period = STEP_SECONDS): number => Math.floor((typeof at === "number" ? at : at.getTime()) / 1000 / period);

/** The code of one step (RFC 6238: the counter is the step number). */
export const codeForStep = (secret: Buffer, step: number, digits = 6, algorithm: "sha1" | "sha256" | "sha512" = "sha1"): string => hotp(secret, BigInt(step), digits, algorithm);

/** The code the authenticator shows at `at`, shifted by `k` steps (k = -2 and 2 are the refused offsets of TC-AUTH-038 (a)). */
export const totpAt = (secret: Buffer, at: Date | number, k = 0): string => codeForStep(secret, stepOf(at) + k);

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/** RFC 4648 base32, upper case, with padding unless `pad` is false. */
export function base32Encode(buf: Buffer, pad = true): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of buf) {
    value = ((value << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  if (pad) while (out.length % 8 !== 0) out += "=";
  return out;
}
export function base32Decode(text: string): Buffer {
  const clean = text.replace(/[\s=-]/g, "").toUpperCase();
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const c of clean) {
    const v = B32.indexOf(c);
    if (v < 0) throw new Error(`not base32: ${JSON.stringify(c)}`);
    value = ((value << 5) | v) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export interface Otpauth {
  secret: Buffer;
  secretBase32: string;
  issuer: string | undefined;
  /** The label with the issuer prefix removed: the account name the URI names. */
  account: string;
  label: string;
  algorithm: string | undefined;
  digits: number | undefined;
  period: number | undefined;
}

/** Parses the `otpauth://totp/...` URI the enrolment page shows (TC-AUTH-038 (d)). Defaults are left `undefined`, so a case can tell "named" from "left at the default". */
export function parseOtpauth(uri: string): Otpauth {
  const u = new URL(uri);
  if (u.protocol !== "otpauth:" || u.hostname !== "totp") throw new Error(`not an otpauth totp URI: ${uri.slice(0, 20)}`);
  const label = decodeURIComponent(u.pathname.replace(/^\//, ""));
  const secretBase32 = u.searchParams.get("secret") ?? "";
  if (secretBase32 === "") throw new Error("the otpauth URI has no secret");
  const colon = label.indexOf(":");
  const num = (k: string): number | undefined => (u.searchParams.has(k) ? Number(u.searchParams.get(k)) : undefined);
  return {
    secret: base32Decode(secretBase32),
    secretBase32,
    issuer: u.searchParams.get("issuer") ?? (colon > 0 ? label.slice(0, colon) : undefined),
    account: colon > 0 ? label.slice(colon + 1).trim() : label,
    label,
    algorithm: u.searchParams.get("algorithm") ?? undefined,
    digits: num("digits"),
    period: num("period"),
  };
}

/** The `otpauth://` URIs in a page (the enrolment page shows one, and its QR code encodes the same text). */
export function otpauthUris(html: string): string[] {
  const text = html.replace(/&amp;/g, "&").replace(/&#38;/g, "&").replace(/&#x26;/g, "&");
  return [...text.matchAll(/otpauth:\/\/totp\/[^\s"'<>]+/g)].map((m) => m[0]);
}
