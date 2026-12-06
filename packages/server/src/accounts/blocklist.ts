// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The password blocklist and the one function that decides whether a new password is acceptable (REQ-SEC-063 length, REQ-SEC-064 blocklist).
// Setup, the removal of the last factor (REQ-SEC-076 item 3) and the change page (REQ-SEC-081) all call `newPasswordAcceptable`; nothing else decides.
// A fresh install makes no network call and no part of a password or a hash leaves the process: the list is a file, read once at start.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { entriesOf, readOperatorList } from "./blocklist-config.js";
import { toCasefold } from "./name.js";

/** The shipped list: the NCSC 100k list of SecLists at a pinned commit, entries of 8 or more code points (decision #148). `<root>/data` in the source tree and the image. */
const SHIPPED_FILE = fileURLToPath(new URL("../../data/blocklist.txt", import.meta.url));
/** The header of the data file: lines that start with this are not entries (a password may start with `#`, but never with `#! `). */
const HEADER = "#! ";

export const MIN_LENGTH_WITHOUT_FACTOR = 15;
export const MIN_LENGTH_WITH_FACTOR = 8;

export interface Blocklist {
  /** Entries held, the shipped list and the operator's together. */
  readonly size: number;
  /** Whether a password, already case folded, is an entry. */
  has(folded: string): boolean;
}

export interface PasswordContext {
  /** The account's name from its opened record, or the input at creation. */
  accountName: string;
  orgName: string | null;
  /** Whether the account has a bound second factor after the action (REQ-SEC-063). */
  hasFactor: boolean;
}

export type PasswordVerdict = { ok: true } | { ok: false; reason: "too_short" | "blocklisted" };

let shipped: string[] | undefined;
function shippedEntries(): string[] {
  shipped ??= entriesOf(readFileSync(SHIPPED_FILE, "utf8")).filter((l) => !l.startsWith(HEADER));
  return shipped;
}

/** How many entries the shipped file holds (a count, for the data file's own test). */
export function shippedEntryCount(): number {
  return shippedEntries().length;
}

function build(extra: readonly string[]): Blocklist {
  const set = new Set<string>();
  for (const e of shippedEntries()) set.add(toCasefold(e));
  for (const e of extra) set.add(toCasefold(e));
  return { size: set.size, has: (folded) => set.has(folded) };
}

let current: Blocklist | undefined;

/**
 * Reads the shipped list and the operator's file once and holds them as a set. An operator file that cannot be read throws, so the server does not
 * start with a weaker list than the operator asked for; the list in force is then unchanged. Without a path only the shipped list is held.
 */
export function configureBlocklist(operatorFile: string | undefined): Blocklist {
  const next = build(operatorFile === undefined ? [] : readOperatorList(operatorFile));
  current = next;
  return next;
}

/** The list in force; before `configureBlocklist` runs it is the shipped list alone. */
export function activeBlocklist(): Blocklist {
  current ??= build([]);
  return current;
}

const codePoints = (s: string): number => [...s].length;

/**
 * Whether a new password may be set. The length rule is REQ-SEC-063: 15 code points, or 8 when the account has a bound second factor after the action.
 * Then the whole password is compared with each entry, both sides case folded and nothing else (the server applies no normalisation before hashing):
 * the shipped list, the operator's list, the account name, the organisation name and the word Witan. The length is checked first, so a short
 * password that is also on a list is told it is too short; the page says which of the two refused it.
 */
export function newPasswordAcceptable(password: string, ctx: PasswordContext, list: Blocklist = activeBlocklist()): PasswordVerdict {
  if (codePoints(password) < (ctx.hasFactor ? MIN_LENGTH_WITH_FACTOR : MIN_LENGTH_WITHOUT_FACTOR)) return { ok: false, reason: "too_short" };
  const folded = toCasefold(password);
  if (list.has(folded)) return { ok: false, reason: "blocklisted" };
  const context = [ctx.accountName, ctx.orgName, "Witan"];
  for (const word of context) if (word !== null && word !== "" && toCasefold(word) === folded) return { ok: false, reason: "blocklisted" };
  return { ok: true };
}
