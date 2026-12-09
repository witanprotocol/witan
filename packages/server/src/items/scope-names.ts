// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

export class ReservedScopeName extends Error {
  constructor() {
    super("scope name is reserved");
  }
}

/** The longest group, scope or org name in code points (REQ-PRIN-033 item 2, REQ-ITEM-015): `ScopeRef.name` `maxLength` in schemas/common.schema.json. */
export const MAX_NAME_CHARS = 200;

/**
 * NFKC, then a full case folding. Upper-casing first and lower-casing after applies the full mappings (`ß` to `ss`, final sigma to sigma)
 * that `toLowerCase` alone does not; it errs only toward refusing more names (for example a dotless i folds to i), never fewer.
 */
export function foldName(name: string): string {
  return name.normalize("NFKC").toUpperCase().toLowerCase().normalize("NFKC");
}

/**
 * Letters of `private` that look like another script's letters (UTS #39 section 4 confusables, the subset that matters for this word).
 * The full confusables table is not shipped: it would be a new data dependency (see the build report). Fullwidth and styled Latin letters
 * are already handled by NFKC.
 */
const LOOKALIKES: Readonly<Record<string, string>> = {
  "р": "p", "ρ": "p",
  "г": "r",
  "і": "i", "ı": "i", "ι": "i", "ӏ": "i",
  "ν": "v", "ѵ": "v",
  "а": "a", "α": "a",
  "е": "e",
};

export function skeleton(name: string): string {
  return [...foldName(name)].map((c) => LOOKALIKES[c] ?? c).join("");
}

/** Setup, the admin page and the test seam all go through this one check (REQ-ITEM-014). */
export function assertScopeNameAllowed(name: string): void {
  const chars = [...name].length;
  if (chars < 1 || chars > MAX_NAME_CHARS) throw new RangeError(`a scope name is 1 to ${MAX_NAME_CHARS} characters`);
  if (foldName(name) === "private" || skeleton(name) === "private") throw new ReservedScopeName();
}
