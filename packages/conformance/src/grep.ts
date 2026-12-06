// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Grep(target, strings) of the crypto cases (spec/security/crypto/conformance-cases.md section 1): search a byte stream
// for each string in UTF-8, UTF-16 (both byte orders), and base64 and hex of its UTF-8 bytes. Base64 is searched at all
// three byte alignments (the string can start at any offset in the encoded stream), as base64 and base64url.

import { expect } from "vitest";

export interface Needle {
  encoding: string;
  bytes: Buffer;
}

/** The base64 text that every alignment of `raw` is guaranteed to contain, i.e. without the characters that depend on neighbouring bytes. */
function base64Core(raw: Buffer, offset: 0 | 1 | 2, url: boolean): string {
  const full = Buffer.concat([Buffer.alloc(offset), raw]).toString(url ? "base64url" : "base64").replace(/=+$/, "");
  const head = [0, 2, 3][offset] as number;
  const tail = (offset + raw.length) % 3 === 0 ? 0 : 1;
  return full.slice(head, full.length - tail);
}

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/** RFC 4648 base32 without padding. */
function base32Plain(buf: Buffer): string {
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
  return out;
}
/**
 * The base32 text every alignment of `raw` is guaranteed to contain: only the characters whose five bits all lie inside
 * `raw`, so neither the padding nor the characters shared with neighbouring bytes are part of the needle.
 */
function base32Core(raw: Buffer, offset: 0 | 1 | 2 | 3 | 4): string {
  const full = base32Plain(Buffer.concat([Buffer.alloc(offset), raw]));
  return full.slice(Math.ceil((offset * 8) / 5), Math.floor(((offset + raw.length) * 8) / 5));
}

export function needles(s: string | Buffer): Needle[] {
  const raw = typeof s === "string" ? Buffer.from(s, "utf8") : s;
  const out: Needle[] = [{ encoding: "raw", bytes: raw }];
  if (typeof s === "string") {
    const le = Buffer.from(s, "utf16le");
    out.push({ encoding: "utf16le", bytes: le }, { encoding: "utf16be", bytes: Buffer.from(le).swap16() });
  }
  out.push({ encoding: "hex", bytes: Buffer.from(raw.toString("hex")) }, { encoding: "HEX", bytes: Buffer.from(raw.toString("hex").toUpperCase()) });
  for (const offset of [0, 1, 2] as const) {
    for (const url of [false, true]) {
      const core = base64Core(raw, offset, url);
      // A needle shorter than 8 characters would match by chance in binary data; strings under ~6 bytes are not canaries.
      if (core.length >= 8) out.push({ encoding: `${url ? "base64url" : "base64"}@${String(offset)}`, bytes: Buffer.from(core) });
    }
  }
  // RFC 4648 base32 (a TOTP secret is shown in it), upper and lower case, at the five byte alignments. Padding is never part of the needle,
  // so the padded and the unpadded form of a value are both found (Cass PI10).
  for (const offset of [0, 1, 2, 3, 4] as const) {
    const core = base32Core(raw, offset);
    if (core.length >= 8) out.push({ encoding: `base32@${String(offset)}`, bytes: Buffer.from(core) }, { encoding: `base32-lower@${String(offset)}`, bytes: Buffer.from(core.toLowerCase()) });
  }
  return out;
}

/** Every (string, encoding) that appears in `target`. An empty result is a pass. */
export function grep(target: Buffer, strings: (string | Buffer)[]): string[] {
  const hits: string[] = [];
  for (const s of strings) {
    for (const n of needles(s)) {
      if (n.bytes.length > 0 && target.includes(n.bytes)) hits.push(`${typeof s === "string" ? s.slice(0, 40) : "<bytes>"} as ${n.encoding}`);
    }
  }
  return hits;
}

/** The members of an uncompressed tar (ustar, as `pg_basebackup -Ft` writes it): name and bytes. */
export function tarMembers(tar: Buffer): { name: string; data: Buffer }[] {
  const out: { name: string; data: Buffer }[] = [];
  let at = 0;
  let longName: string | undefined;
  while (at + 512 <= tar.length) {
    const h = tar.subarray(at, at + 512);
    if (h.every((b) => b === 0)) break;
    const text = (a: number, b: number): string => h.toString("utf8", a, b).replace(/\0.*$/s, "");
    const size = parseInt(text(124, 136).trim() || "0", 8);
    const type = String.fromCharCode(h[156] ?? 0);
    const prefix = text(345, 500);
    const name = longName ?? (prefix ? `${prefix}/${text(0, 100)}` : text(0, 100));
    const data = tar.subarray(at + 512, at + 512 + size);
    if (type === "L") longName = data.toString("utf8").replace(/\0.*$/s, "");
    else {
      out.push({ name, data });
      longName = undefined;
    }
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return out;
}

/** Whether `a` and `b` (UTF-8) appear within `window` bytes of each other anywhere in `target`: a read log entry names a person and a version. */
export function grepNear(target: Buffer, a: string, b: string, window = 1024): boolean {
  const na = Buffer.from(a);
  const nb = Buffer.from(b);
  let from = 0;
  for (;;) {
    const i = target.indexOf(na, from);
    if (i < 0) return false;
    const lo = Math.max(0, i - window);
    const hi = Math.min(target.length, i + na.length + window);
    if (target.subarray(lo, hi).includes(nb)) return true;
    from = i + 1;
  }
}

/** Whether a byte is an ASCII letter or digit (an underscore delimits: `guard_bob` holds the name `bob`). */
const alnum = (b: number | undefined): boolean => b !== undefined && ((b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a));

/** The stored forms of a short string that count as a whole value: itself, its hex (both cases) and its base64 and base64url, each with and without padding. */
function shortForms(s: string): Needle[] {
  const raw = Buffer.from(s, "utf8");
  const forms: Needle[] = [{ encoding: "raw", bytes: raw }, { encoding: "hex", bytes: Buffer.from(raw.toString("hex")) }, { encoding: "HEX", bytes: Buffer.from(raw.toString("hex").toUpperCase()) }];
  for (const [name, text] of [["base64", raw.toString("base64")], ["base64url", raw.toString("base64url")]] as const) {
    forms.push({ encoding: name, bytes: Buffer.from(text.replace(/=+$/, "")) });
    if (/=$/.test(text)) forms.push({ encoding: `${name}-padded`, bytes: Buffer.from(text) });
  }
  const seen = new Set<string>();
  return forms.filter((f) => (seen.has(f.encoding + f.bytes.toString("latin1")) ? false : (seen.add(f.encoding + f.bytes.toString("latin1")), true)));
}

/** Whether `bytes` appears in `target` as a whole stored value: in text, bounded by non-alphanumeric bytes (a `\x` or `0x` prefix bounds a hex form); in a binary copy, right after a length header. */
function foundAsValue(target: Buffer, bytes: Buffer, binary: boolean, headerOnly = false): boolean {
  const n = bytes.length;
  const short1 = Buffer.from([((n + 1) << 1) | 1]);
  const long4 = Buffer.alloc(4);
  long4.writeUInt32LE((n + 4) << 2);
  for (let from = 0; ; ) {
    const i = target.indexOf(bytes, from);
    if (i < 0) return false;
    from = i + 1;
    const before = i > 0 ? target[i - 1] : undefined;
    const after = target[i + n];
    if (binary) {
      if (n < 3) return false;
      if (before === short1[0]) return true;
      if (i >= 4 && target.subarray(i - 4, i).equals(long4)) return true;
      if (n >= 4 && !headerOnly && !alnum(before) && !alnum(after)) return true;
    } else {
      const prefixed = before === 0x78 && i >= 2 && (target[i - 2] === 0x5c || target[i - 2] === 0x30);
      if ((!alnum(before) || prefixed) && !alnum(after)) return true;
    }
  }
}

/**
 * Grep for the directory strings (crypto cases, section 1; REQ-CRYPT-111, 124): a string of 8 bytes or more is searched with `grep` (every encoding, every alignment).
 * A shorter one (`bob`, `erin`) would match by chance in binary data and in the hex of a ciphertext, so it counts only as a whole stored value in each of its forms
 * (itself, hex, base64 and base64url of the whole string, with and without padding): in a text target (a logical dump, a log) bounded on each side by a byte that is
 * not a letter or digit (an underscore delimits; a `\x` or `0x` prefix bounds a hex form); in a binary copy (`binary`) right after a length header (the one-byte header
 * of a short value, or the four-byte header of a long one), or, for a form of 4 bytes or more, bounded by non-alphanumeric bytes as in text. A form shorter than 3 bytes is
 * not searched in a binary copy (dumps and text targets still search it). UTF-16 forms are searched anywhere (their zero bytes make a chance match impossible). The hash
 * format prefixes are searched as plain text wherever they occur. Each call states its limits (`grepLimits`) on the console of the running case, which the verbose
 * reporter prints with the case, once per case and set of strings (spec section 1: the report of each case that uses Grep states them).
 */
export function grepDirectory(target: Buffer, dir: { strings: string[]; plainPrefixes: string[] }, o: { binary?: boolean; headerOnly?: boolean } = {}): string[] {
  if (o.headerOnly !== true) stateLimits(dir, o.binary === true);
  const hits: string[] = [];
  for (const s of dir.strings) {
    if (Buffer.byteLength(s, "utf8") >= 8) {
      hits.push(...grep(target, [s]));
      continue;
    }
    for (const n of needles(s)) {
      if ((n.encoding === "utf16le" || n.encoding === "utf16be") && target.includes(n.bytes)) hits.push(`${s} as ${n.encoding}`);
    }
    for (const f of shortForms(s)) {
      if (f.bytes.length > 0 && foundAsValue(target, f.bytes, o.binary === true, o.headerOnly === true)) {
        hits.push(`${s} as ${f.encoding}`);
        break;
      }
    }
  }
  for (const p of dir.plainPrefixes) if (target.includes(Buffer.from(p, "utf8"))) hits.push(`${p} as raw`);
  return hits;
}

/** The limits of `grepDirectory` for these strings, as the report states them: each string under 8 bytes, and each encoding under 3 bytes in a binary copy. */
export function grepLimits(dir: { strings: string[] }, binary: boolean): string[] {
  const out: string[] = [];
  for (const s of dir.strings) {
    const n = Buffer.byteLength(s, "utf8");
    if (n >= 8) continue;
    out.push(`Grep searched "${s}" (${n} bytes) only as a whole stored value (bounded by delimiters in text, after a length header in a binary copy), not as every occurrence`);
    if (binary) for (const f of shortForms(s)) if (f.bytes.length < 3) out.push(`Grep did not search the ${f.encoding} form of "${s}" (${f.bytes.length} bytes) in a binary copy`);
  }
  return out;
}
const stated = new Set<string>();
function stateLimits(dir: { strings: string[] }, binary: boolean): void {
  const test = expect.getState().currentTestName ?? "";
  for (const line of grepLimits(dir, binary)) {
    const key = `${test}\u0000${line}`;
    if (stated.has(key)) continue;
    stated.add(key);
    console.log(`[grep limit] ${line}`);
  }
}

/**
 * Positive control for the binary mode of `grepDirectory`: a short class M text value the stores hold (a scope kind or a status) must be found in the same physical copy
 * THROUGH THE LENGTH HEADER ALONE (a match bounded by non-alphanumerics does not count, since the cluster's catalogue text gives such matches on its own). If none is, the
 * header model does not fit this cluster and every binary check of the run would pass silently. Returns the values found. The four-byte header is covered by the unit
 * tests only: no stored value of a fixture is long enough to be written with it uncompressed.
 */
export function binaryControl(physical: Buffer): string[] {
  return ["org", "group", "active", "pending", "draft", "confirmed", "admin"].filter((v) => grepDirectory(physical, { strings: [v], plainPrefixes: [] }, { binary: true, headerOnly: true }).length > 0);
}
