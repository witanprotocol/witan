// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Account names of the built-in directory (REQ-PRIN-027). The one place that decides which names may be created and which names are the same name.
//
// The key form of a name S is toNFKC(toCasefold(toNFKC(T))), where T is S with its leading and trailing White_Space removed, and toCasefold is the full
// case folding (statuses C and F of CaseFolding.txt). It is frozen into every lookup entry, counter and known-answer vector, so changing it re-keys a
// deployment. A password never passes through here: its only processing is the hash.
import { CASE_FOLDING } from "./casefold-table.js";

/** The longest account name, in code points of its stored NFC form (REQ-PRIN-027 item 1). */
export const MAX_USERNAME_LENGTH = 256;

/**
 * Whether a typed name is longer than any account name can be: more than `MAX_USERNAME_LENGTH` code points once in NFC. A canonical decomposition is at
 * most 4 code points of at most 2 UTF-16 units each, so a longer input is refused before it is normalised.
 */
export function nameTooLong(raw: string): boolean {
  if (raw.length > MAX_USERNAME_LENGTH * 8) return true;
  let n = 0;
  for (const _ of raw.normalize("NFC")) if (++n > MAX_USERNAME_LENGTH) return true;
  return false;
}

export type NameRefusal = "empty" | "too_long" | "space" | "control" | "bidi" | "unassigned" | "not_identifier" | "compat_variant" | "context";

const FOLD = new Map<number, string>(CASE_FOLDING);

/** Leading and trailing code points of the Unicode property White_Space removed; inner ones stay. */
export function trimWhiteSpace(s: string): string {
  return s.replace(/^\p{White_Space}+/u, "").replace(/\p{White_Space}+$/u, "");
}

/** Full case folding: the mappings of status C and F of the Unicode Character Database file CaseFolding.txt. Not `toLowerCase`. */
export function toCasefold(s: string): string {
  let out = "";
  for (const ch of s) out += FOLD.get(ch.codePointAt(0) as number) ?? ch;
  return out;
}

/** Two account names are the same name when their key forms are equal (REQ-PRIN-027 item 2). */
export function keyForm(typed: string): string {
  return toCasefold(trimWhiteSpace(typed).normalize("NFKC")).normalize("NFKC");
}

// Code points of the bidirectional formatting characters (REQ-PRIN-026 item 5).
export const BIDI = new Set([0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]);
// RFC 5892 CONTEXTJ and CONTEXTO: refused outright, since the contextual rules are not implemented (the spec allows refusing more than it requires).
const CONTEXT = new Set([0x200c, 0x200d, 0x00b7, 0x0375, 0x05f3, 0x05f4, 0x30fb, ...range(0x0660, 0x0669), ...range(0x06f0, 0x06f9)]);
// RFC 5892 section 2.6 exceptions: PVALID despite their category, and DISALLOWED despite theirs.
const EXCEPTION_VALID = new Set([0x00df, 0x03c2, 0x06fd, 0x06fe, 0x0f0b, 0x3007]);
const EXCEPTION_DISALLOWED = new Set([0x0640, 0x07fa, 0x302e, 0x302f, ...range(0x3031, 0x3035), 0x303b]);

function range(a: number, b: number): number[] {
  const out: number[] = [];
  for (let i = a; i <= b; i++) out.push(i);
  return out;
}

const CONTROL = /^\p{Cc}$/u;
const WHITE_SPACE = /^\p{White_Space}$/u;
const UNASSIGNED = /^\p{Cn}$/u;
const IGNORABLE = /^[\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]$/u;
const LETTER_DIGIT = /^[\p{Ll}\p{Lu}\p{Lo}\p{Nd}\p{Lm}\p{Mn}\p{Mc}]$/u;
// Old Hangul jamo (conjoining L, V and T): disallowed by RFC 8264 (OldHangulJamo).
const OLD_HANGUL = (cp: number): boolean => (cp >= 0x1100 && cp <= 0x11ff) || (cp >= 0xa960 && cp <= 0xa97f) || (cp >= 0xd7b0 && cp <= 0xd7ff);

/** The reason one code point is not allowed in the PRECIS IdentifierClass (RFC 8264 section 4.2), or null when it is allowed. */
function refusalOf(cp: number): NameRefusal | null {
  if (cp >= 0x21 && cp <= 0x7e) return null; // ASCII7
  if (BIDI.has(cp)) return "bidi";
  if (CONTEXT.has(cp)) return "context";
  const ch = String.fromCodePoint(cp);
  if (CONTROL.test(ch)) return "control";
  if (WHITE_SPACE.test(ch)) return "space";
  if (UNASSIGNED.test(ch)) return "unassigned";
  if (EXCEPTION_VALID.has(cp)) return null;
  if (EXCEPTION_DISALLOWED.has(cp) || IGNORABLE.test(ch)) return "not_identifier";
  if (ch.normalize("NFKC") !== ch) return "compat_variant";
  if (OLD_HANGUL(cp)) return "not_identifier";
  return LETTER_DIGIT.test(ch) ? null : "not_identifier";
}

/**
 * Whether an account may be created with this name (REQ-PRIN-027 item 1). `stored` is the name as given, in NFC (REQ-CRYPT-111 item 1).
 * Code points of the PRECIS IdentifierClass only; spaces, controls, bidirectional and other ignorable characters, unassigned code points, every code
 * point NFKC changes and every code point of a contextual rule are refused.
 */
export function checkCreatable(name: string): { ok: true; stored: string } | { ok: false; reason: NameRefusal } {
  if (name === "") return { ok: false, reason: "empty" };
  if (nameTooLong(name)) return { ok: false, reason: "too_long" };
  if (/\p{Surrogate}/u.test(name)) return { ok: false, reason: "not_identifier" };
  const stored = name.normalize("NFC");
  for (const ch of stored) {
    const reason = refusalOf(ch.codePointAt(0) as number);
    if (reason !== null) return { ok: false, reason };
  }
  return { ok: true, stored };
}
