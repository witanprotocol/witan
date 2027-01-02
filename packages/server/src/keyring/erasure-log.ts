// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The erasure log as a file (REQ-CRYPT-132): the form of one line, its tag, and the two comparisons made with it. This module reads and writes nothing, so that
// the server, `witan backup`, `witan load` and `witan restore` judge a file by the same rules.
import { createHmac, timingSafeEqual, type KeyObject } from "node:crypto";
import { info, lp } from "../crypto/encoding.js";
import { deriveKey } from "../crypto/kdf.js";

export const ERASURE_LOG_FILE = "witan-erasure-log.jsonl";

/** One entry of the log. A field that does not apply to its kind is "". */
export interface ErasureEntry {
  /** From 1, without gaps. */
  entry: number;
  /** `version`: one erased version. `person`: an erasure of personal data. `lost`: a number that a restore could not recover. */
  kind: "version" | "person" | "lost";
  version_id: string;
  dek_id: string;
  person: string;
  /** `Date.toISOString()`. */
  time: string;
  admin: string;
  /** `name=number`, sorted by name, joined by commas. */
  counts: string;
  action_id: string;
  /** The action ID of the last restore that the keyring had gone through when the entry was written, or "" (REQ-CRYPT-132 item 6). */
  history: string;
  /** The group or org scope that the version was in when it was erased, or "": a private note, a person, a lost number. Never a private scope. */
  scope: string;
}

/** The order of the tag. The org ID goes first. */
const FIELDS = ["entry", "kind", "version_id", "dek_id", "person", "time", "admin", "counts", "action_id", "history", "scope"] as const;
const LINE_KEYS = [...FIELDS, "org_key_version", "tag"];

export const erasureLogKey = (orgKey: KeyObject, orgId: string, orgKeyVersion: number): KeyObject => deriveKey(orgKey, info("witan/v1/erasure-log", orgId, orgKeyVersion));

export function erasureTag(key: KeyObject, orgId: string, e: ErasureEntry): string {
  const mac = createHmac("sha256", key).update(lp(orgId));
  for (const f of FIELDS) mac.update(lp(e[f]));
  return mac.digest("hex");
}

/** The tag of the last line, which says where the file ends. It cannot be taken for the tag of an entry, which has a number after the org ID and more fields. */
const endTag = (key: KeyObject, orgId: string, end: number): string => createHmac("sha256", key).update(lp(orgId)).update(lp("end")).update(lp(end)).digest("hex");
const END_LINE = /^\{"end":(\d{1,9}),"org_key_version":(\d{1,9}),"tag":"([0-9a-f]{64})"\}$/;

/** The whole file for these entries, which are in the order of their numbers. The last line says where it ends, so that a file without it is known to be cut off. */
export function formatLog(entries: readonly ErasureEntry[], k: { key: KeyObject; orgId: string; orgKeyVersion: number }): string {
  const end = entries.at(-1)?.entry ?? 0;
  return [
    ...entries.map((e) => JSON.stringify({ ...Object.fromEntries(FIELDS.map((f) => [f, e[f]])), org_key_version: k.orgKeyVersion, tag: erasureTag(k.key, k.orgId, e) })),
    JSON.stringify({ end, org_key_version: k.orgKeyVersion, tag: endTag(k.key, k.orgId, end) }),
  ].map((l) => `${l}\n`).join("");
}

/** A line as read. `entry` is null when it is not the exact form of an entry. */
export interface CopyLine {
  /** The number it stands for: its own, or its place when it has none that can be read. */
  number: number;
  entry: ErasureEntry | null;
  orgKeyVersion: number;
  tag: string;
  /** What the line names, as far as it can still be read. Nothing vouches for it, so it may only make a judgement stricter. */
  reads?: { dek_id: string | undefined; action_id: string | undefined };
}

/** The number of the line that stands for an end that is damaged or gone. No entry has it, so nothing ever explains it: nobody can tell what came there. */
export const NO_END = 0;

const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 1;

function validShape(e: ErasureEntry): boolean {
  const at = new Date(e.time);
  if (Number.isNaN(at.getTime()) || at.toISOString() !== e.time || e.action_id === "") return false;
  const set = (...names: Array<keyof ErasureEntry>): boolean => (["version_id", "dek_id", "person", "admin"] as const).every((f) => (e[f] !== "") === names.includes(f));
  if (e.scope !== "" && e.kind !== "version") return false;
  switch (e.kind) {
    case "version":
      return set("version_id", "dek_id") && e.counts === "";
    case "person":
      return set("person", "admin");
    case "lost":
      return set() && e.counts === "";
    default:
      return false;
  }
}

const linesIn = (text: string): string[] => text.split("\n").map((l) => l.trimEnd()).filter((l) => l !== "");

/** Reads the entries of a file. Never throws. An empty line stands for nothing. The tags are not checked here, and neither is the end: see `readLog`. */
export function parseLog(text: string): CopyLine[] {
  return linesIn(text)
    .filter((l) => !END_LINE.test(l))
    .map((line, i) => {
      let o: Record<string, unknown> = {};
      try {
        const v: unknown = JSON.parse(line);
        if (typeof v === "object" && v !== null) o = v as Record<string, unknown>;
      } catch {
        // Not JSON: it stands for its place.
      }
      const number = isCount(o["entry"]) ? o["entry"] : i + 1;
      const typed =
        Object.keys(o).length === LINE_KEYS.length &&
        LINE_KEYS.every((k) => Object.hasOwn(o, k)) &&
        isCount(o["entry"]) &&
        isCount(o["org_key_version"]) &&
        LINE_KEYS.every((k) => k === "entry" || k === "org_key_version" || typeof o[k] === "string");
      const reads = { dek_id: /"dek_id":"([^"]+)"/.exec(line)?.[1], action_id: /"action_id":"([^"]+)"/.exec(line)?.[1] }; // also from a line that is cut off
      if (!typed) return { number, entry: null, orgKeyVersion: 0, tag: "", reads };
      const entry = Object.fromEntries(FIELDS.map((f) => [f, o[f]])) as unknown as ErasureEntry;
      return { number, entry: validShape(entry) ? entry : null, orgKeyVersion: o["org_key_version"] as number, tag: o["tag"] as string, reads };
    });
}

/** The key for an org key version, or null when the keyring does not have that version. */
export type KeyOf = (orgKeyVersion: number) => KeyObject | null;

export function tagIsRight(line: CopyLine, orgId: string, keyOf: KeyOf): boolean {
  const key = line.entry && keyOf(line.orgKeyVersion);
  if (!line.entry || !key || !/^[0-9a-f]{64}$/.test(line.tag)) return false;
  return timingSafeEqual(Buffer.from(erasureTag(key, orgId, line.entry), "hex"), Buffer.from(line.tag, "hex"));
}

const same = (a: ErasureEntry, b: ErasureEntry): boolean => FIELDS.every((f) => a[f] === b[f]);
const byNumber = (entries: readonly ErasureEntry[]): Map<number, ErasureEntry> => new Map(entries.map((e) => [e.entry, e]));

/** The number in a last line with a right tag, or null for any other line. */
function endIn(line: string, orgId: string, keyOf: KeyOf): number | null {
  const [, end, version, tag] = END_LINE.exec(line) ?? [];
  const key = version === undefined ? null : keyOf(Number(version));
  return key && timingSafeEqual(Buffer.from(endTag(key, orgId, Number(end)), "hex"), Buffer.from(tag as string, "hex")) ? Number(end) : null;
}

const rightIn = (lines: readonly CopyLine[]): ErasureEntry[] => lines.flatMap((l) => (l.entry ? [l.entry] : []));

/** The lines, without the entry where the tag is not right: such a line says nothing. */
const withRightTags = (lines: readonly CopyLine[], orgId: string, keyOf: KeyOf): CopyLine[] => {
  const seen = new Set<string>();
  // The same right line twice says the same as once (two copies put together in one file).
  const right = lines.flatMap((l) => {
    if (!tagIsRight(l, orgId, keyOf)) return [{ ...l, entry: null }];
    if (seen.has(l.tag)) return [];
    seen.add(l.tag);
    return [l];
  });
  const times = new Map<number, number>();
  for (const l of right) if (l.entry) times.set(l.number, (times.get(l.number) ?? 0) + 1);
  // Two right lines with one number: nothing explains either of them.
  return right.map((l) => ((l.entry ? times.get(l.number) !== 1 : times.has(l.number)) ? { ...l, entry: null, number: -1 } : l));
};

/**
 * Reads a whole file and checks the tags and the end. A number that the end counts and that has no line is added as a damaged line. So is `NO_END`, when the end is not known: the
 * last line is not a right end, or a second copy starts in the file before the first one has ended.
 */
export function readLog(text: string, orgId: string, keyOf: KeyOf): CopyLine[] {
  const lines = withRightTags(parseLog(text), orgId, keyOf);
  const nothing = { entry: null, orgKeyVersion: 0, tag: "" };
  let highest = 0;
  /** The last number of the copy that has not ended yet. */
  let last = 0;
  let ended = false;
  let whole = true;
  for (const line of linesIn(text)) {
    const end = endIn(line, orgId, keyOf);
    ended = end !== null;
    if (end !== null) {
      if (end < last) whole = false;
      highest = Math.max(highest, end);
      last = 0;
      continue;
    }
    const [l] = parseLog(line);
    if (!l || !tagIsRight(l, orgId, keyOf)) continue;
    if (l.number <= last) whole = false;
    last = l.number;
  }
  const there = new Set(lines.map((l) => l.number));
  for (let n = upTo(rightIn(lines)).number + 1; n <= highest; n++) if (!there.has(n)) lines.push({ number: n, ...nothing });
  return ended && whole ? lines : [...lines, { number: NO_END, ...nothing }];
}

/**
 * The entries of a file that would be lost when `next` is written in its place: those that `next` lacks or holds with other values. `lost` in the file loses nothing
 * when `next` has any entry under that number; the other way round it does.
 */
export function lostBy(lines: readonly CopyLine[], next: readonly ErasureEntry[]): ErasureEntry[] {
  const held = byNumber(next);
  return lines.flatMap(({ entry: e }) => {
    const n = e && held.get(e.entry);
    return !e || (n && (same(e, n) || e.kind === "lost")) ? [] : [e];
  });
}

/** What an entry erased, whatever its number is. */
const nameOf = (e: ErasureEntry): string => (e.kind === "person" ? `person ${e.action_id}` : `version ${e.dek_id}`);

/**
 * The entries of a file whose data key, or for a person whose action, `log` names under no number: what is really unknown there. An entry that was added later
 * (REQ-CRYPT-132 item 8) has another number in the log than in the file it came from.
 */
export function unnamedIn(lines: readonly CopyLine[], log: readonly ErasureEntry[]): ErasureEntry[] {
  const named = new Set(log.flatMap((e) => (e.kind === "lost" ? [] : [nameOf(e)])));
  return lines.flatMap(({ entry: e }) => (e && e.kind !== "lost" && !named.has(nameOf(e)) ? [e] : []));
}

/** Whether a line that says nothing stands for a number that `next` does not have. */
export function uncovered(lines: readonly CopyLine[], next: ReadonlyArray<Pick<ErasureEntry, "entry">>): boolean {
  const held = new Set(next.map((e) => e.entry));
  return lines.some((l) => !l.entry && !held.has(l.number));
}

/** Whether no line of a file that has lines says anything: it belongs to another brain, or it is damaged as a whole. */
export const saysNothing = (lines: readonly CopyLine[]): boolean => lines.length > 0 && lines.every((l) => !l.entry);

/** The entries that the file does not hold with these values. */
export function missingIn(lines: readonly CopyLine[], entries: readonly ErasureEntry[]): ErasureEntry[] {
  const held = byNumber(lines.flatMap((l) => (l.entry ? [l.entry] : [])));
  return entries.filter((e) => {
    const h = held.get(e.entry);
    return !h || !same(h, e);
  });
}

/** The entries of a copy that carry a history this keyring does not know. */
export interface UnknownHistory {
  history: string;
  entries: number;
  /** The time of the earliest one. */
  first: string;
}

/** Which of these entries were written after a restore that is not in `known` (REQ-CRYPT-132 item 7). */
export function unknownIn(entries: readonly ErasureEntry[], known: ReadonlySet<string>): UnknownHistory[] {
  const found = new Map<string, UnknownHistory>();
  for (const { history, time } of entries) {
    if (history === "" || known.has(history)) continue;
    const u = found.get(history);
    found.set(history, { history, entries: (u?.entries ?? 0) + 1, first: u && u.first < time ? u.first : time });
  }
  return [...found.values()];
}

/** What the operator checks against the delete they remember. After item 8 the last number can have an old time, so the latest time counts. */
export const upTo = (entries: readonly ErasureEntry[]): { number: number; time: string } =>
  entries.reduce((m, e) => ({ number: Math.max(m.number, e.entry), time: e.time > m.time ? e.time : m.time }), { number: 0, time: "" });

/** The same for one copy, with its own values: the log can hold later deletes, which would hide that the copy is too old. A `lost` entry has the time of a restore. */
export const copyEnds = (entries: readonly ErasureEntry[]): string =>
  `the copy goes up to number ${String(upTo(entries).number)}, and the latest delete in it is of ${upTo(entries.filter((e) => e.kind !== "lost")).time}. Deletes made after that time and before the database was put back are not known here, and those notes can still be read. If you expect a later one, look for a newer copy`;

/** The numbers below the highest entry of a copy for which it has no line. The server never writes such a file, so somebody changed it. */
export function absentIn(lines: readonly CopyLine[]): number[] {
  const there = new Set(lines.map((l) => l.number));
  return Array.from({ length: upTo(rightIn(lines)).number }, (_, i) => i + 1).filter((n) => !there.has(n));
}

/** Both hold a real entry under one number, and not the same one. */
const clash = (a: ErasureEntry, b: ErasureEntry): boolean => !same(a, b) && a.kind !== "lost" && b.kind !== "lost";

const PERSON_IN_COPY = "the copy of the erasure log holds the erasure of a person, which this release cannot replay. Use the release that wrote it";

/** The file cannot be used. Nothing was changed. */
export class ErasureLogRefused extends Error {}

/**
 * The damaged lines of a file that `by` does not explain. A number alone says nothing: after a restore it can belong to another delete. So `by` has to hold every right line of
 * the file with the same values, and its entry under that number must not be from after a restore that the file does not know. An entry `lost` is a loss that was stated; nothing else explains a file without one right line.
 * It is another delete all the same when the file shows it on a right line, or when what can still be read of the damaged line names both another data key and another action.
 * `known`: the restores that the keyring went through, the oldest first. The start, the empty text, comes before all of them.
 * `histories`: those that the file knows from lines that are not in `lines`.
 */
export function unexplained(lines: readonly CopyLine[], by: readonly ErasureEntry[], known: ReadonlySet<string>, histories: readonly string[] = []): number[] {
  const damaged = lines.filter((l) => !l.entry).map((l) => l.number);
  const right = lines.flatMap((l) => (l.entry ? [l.entry] : []));
  if (damaged.length === 0 || lostBy(lines, by).length > 0) return damaged;
  const order = new Map(["", ...known].map((h, i) => [h, i]));
  const its = new Set([...right.map((e) => e.history), ...histories]);
  const newest = Math.max(-1, ...[...its].map((h) => order.get(h) ?? -1));
  const held = byNumber(by);
  const named = new Set(right.filter((e) => e.kind !== "lost").map(nameOf));
  const reads = lines.filter((l) => !l.entry && l.reads?.dek_id !== undefined && l.reads.action_id !== undefined);
  const other = (n: number, e: ErasureEntry): boolean => e.kind !== "lost" && (named.has(nameOf(e)) || reads.some((l) => l.number === n && l.reads?.dek_id !== e.dek_id && l.reads?.action_id !== e.action_id));
  return damaged.filter((n) => {
    if (n === NO_END) return true; // also when such a loss was stated before: a later file can be cut off at the same place
    const e = held.get(n);
    return !e || other(n, e) || !(e.kind === "lost" || its.has(e.history) || (order.get(e.history) ?? Infinity) <= newest);
  });
}

/** What the lines of a file that say nothing stand for, and the numbers that it has no line for. */
export interface Doubts {
  damaged: number[];
  absent: number[];
  /** Nobody can read these lines or numbers of the file. They are taken for these entries, each under its number. */
  taken: ErasureEntry[];
}

/** Judges one file by every log in `by`: one that explains a number is enough. `absent` comes from `absentIn`, before any line was left out. */
export function doubtsIn(lines: readonly CopyLine[], absent: readonly number[], by: ReadonlyArray<readonly ErasureEntry[]>, known: ReadonlySet<string>, histories: readonly string[] = []): Doubts {
  const all = [...lines, ...absent.map((number): CopyLine => ({ number, entry: null, orgKeyVersion: 0, tag: "" }))];
  const open = new Set(all.filter((l) => !l.entry).map((l) => l.number));
  const taken: ErasureEntry[] = [];
  for (const log of by) {
    if (open.size === 0) break;
    const still = new Set(unexplained(all, log, known, histories));
    for (const e of log) if (open.has(e.entry) && !still.has(e.entry)) { open.delete(e.entry); taken.push(e); }
  }
  return { damaged: lines.filter((l) => !l.entry && open.has(l.number)).map((l) => l.number), absent: absent.filter((n) => open.has(n)), taken: taken.sort((a, b) => a.entry - b.entry) };
}

export interface LogFile {
  path: string;
  lines: CopyLine[];
}

/**
 * Puts every file that was given together with the log of the keyring (REQ-CRYPT-132). Changes nothing. A delete is known by its data key and not by its number: it keeps its
 * number where that is free, and goes to the end of the log otherwise (`late`).
 */
export function planFiles(o: { files: readonly LogFile[]; table: readonly ErasureEntry[]; known: ReadonlySet<string> }): { add: ErasureEntry[]; late: ErasureEntry[]; lost: number[]; log: ErasureEntry[]; unknown: UnknownHistory[] } {
  const merged = byNumber(o.table);
  const add: ErasureEntry[] = [];
  const clashing: LogFile[] = [];
  let highest = Math.max(0, ...o.table.map((e) => e.entry));
  for (const f of o.files) {
    const right = f.lines.flatMap((l) => (l.entry ? [l.entry] : []));
    if (right.some((e) => e.kind === "person")) throw new ErasureLogRefused(PERSON_IN_COPY);
    if (right.some((e) => merged.has(e.entry) && clash(merged.get(e.entry) as ErasureEntry, e))) {
      clashing.push(f);
      continue;
    }
    for (const e of right) {
      const t = merged.get(e.entry);
      if (t && !(t.kind === "lost" && e.kind !== "lost")) continue;
      add.push(e);
      merged.set(e.entry, e);
    }
    const numbers = new Set(f.lines.map((l) => l.number));
    let end = upTo(right).number;
    if (numbers.has(NO_END)) {
      // Damaged lines at the end stand for the numbers after the last right one, and for the next one at least.
      const after = f.lines.slice(f.lines.findLastIndex((l) => l.entry) + 1).filter((l) => l.number !== NO_END);
      end += Math.max(after.length, 1);
    } else while (numbers.has(end + 1)) end++;
    highest = Math.max(highest, end);
  }
  const lost: number[] = [];
  for (let n = 1; n <= highest; n++) if (!merged.has(n)) lost.push(n);
  const late: ErasureEntry[] = [];
  const named = new Set([...merged.values()].map(nameOf));
  for (const e of clashing.flatMap((f) => unnamedIn(f.lines, []))) {
    if (named.has(nameOf(e))) continue;
    named.add(nameOf(e));
    late.push({ ...e, entry: highest + late.length + 1 });
  }
  return { add: add.sort((a, b) => a.entry - b.entry), late, lost, log: [...merged.values()], unknown: unknownIn([...add, ...late], o.known) };
}

export function shortList(numbers: readonly number[]): string {
  const real = [...new Set(numbers.filter((n) => n > 0))];
  const shown = real.slice(0, 10).map(String).join(", ");
  const list = real.length > 10 ? `numbers ${shown} and ${String(real.length - 10)} more` : `${real.length === 1 ? "number" : "numbers"} ${shown}`;
  const twice = numbers.some((n) => n < 0) ? "a number that is there twice" : ""; // see `withRightTags`
  return [real.length > 0 ? list : "", twice].filter(Boolean).join(", ");
}
