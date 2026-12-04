// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Grep(target, strings) of the crypto cases (spec/security/crypto/conformance-cases.md section 1): search a byte stream
// for each string in UTF-8, UTF-16 (both byte orders), and base64 and hex of its UTF-8 bytes. Base64 is searched at all
// three byte alignments (the string can start at any offset in the encoded stream), as base64 and base64url.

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
