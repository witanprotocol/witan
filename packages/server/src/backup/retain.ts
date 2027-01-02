// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The files of the backup folder and how long a keyring file may stay there (REQ-CRYPT-061). Everything is judged by the start time in the file's name, never
// by the file's own date: a copy or a sync tool changes that date, and the dump holds the keys as they were when it started.
import { lstatSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import type { BackupHeader } from "./seal.js";

export const DEFAULT_ERASURE_BOUND_DAYS = 30;
/** REQ-CRYPT-061 item 3: the most a self-managed deployment may set. */
export const MAX_ERASURE_BOUND_DAYS = 90;

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
/** A scheduled run may start this much later than its interval says, and a keyring file must still be gone in time. */
const LATE_RUN_MS = HOUR_MS;
/** A start time further ahead of this host's clock than this was written under a wrong clock: its age cannot be judged. */
const FUTURE_MS = HOUR_MS;

/** WITAN_ERASURE_BOUND_DAYS: whole days from 1 to 90, 30 when unset. Used by the backup and shown on the admin page. */
export function parseErasureBound(env: NodeJS.ProcessEnv): number {
  const raw = env["WITAN_ERASURE_BOUND_DAYS"];
  if (raw === undefined || raw === "") return DEFAULT_ERASURE_BOUND_DAYS;
  const days = /^\d{1,4}$/.test(raw) ? Number(raw) : Number.NaN;
  if (!(days >= 1 && days <= MAX_ERASURE_BOUND_DAYS)) {
    throw new Error(`WITAN_ERASURE_BOUND_DAYS must be a whole number of days from 1 to ${String(MAX_ERASURE_BOUND_DAYS)} (REQ-CRYPT-061)`);
  }
  return days;
}

export const PARTIAL = ".partial";
/** A start time in a file name. */
export const stamp = (at: Date): string => at.toISOString().replace(/\.\d+Z$/, "Z").replace(/[-:]/g, "");

/**
 * `witan-items-<start>-<pair>.age`, and `witan-keyring-<start>-<bound>d-<pair>.age`: the bound in force at the dump is in the name, so a bound raised later
 * keeps no earlier file longer (REQ-CRYPT-061 item 5). The names `witan-items-*` and `witan-keyring-*` are this command's; every other file in the folder is
 * left alone. The copy of the erasure log (STAGE5 S5-1) gets its own name in this folder, `witan-erasure-log*`, and never expires with the keyring files.
 */
export const itemsName = (start: Date, pair: string): string => `witan-items-${stamp(start)}-${pair}.age`;
export const keyringName = (start: Date, boundDays: number, pair: string): string => `witan-keyring-${stamp(start)}-${String(boundDays)}d-${pair}.age`;

/** The name `witan backup` gave the file with this header. */
export const nameOf = (h: BackupHeader): string =>
  h.kind === "items" ? itemsName(new Date(h.items_started_at), h.pair) : keyringName(new Date(h.keyring_started_at as string), h.erasure_bound_days, h.pair);

const KEYRING = /^witan-keyring-(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z-(\d{1,2})d-[0-9a-f]+\.age(\.partial)?$/;

function parseKeyringName(name: string): { start: number; boundDays: number } | null {
  const m = KEYRING.exec(name);
  if (!m) return null;
  const start = Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`);
  return Number.isNaN(start) ? null : { start, boundDays: Number(m[7]) };
}

export interface Expiry {
  deleted: string[];
  /** Keyring files whose age cannot be judged (a changed name, or a start time in the future), or that could not be deleted. The operator has to act. */
  unjudged: string[];
  /** The start of the newest keyring file whose age could be told, deleted now or not; null when there was none. */
  newest: Date | null;
  /** Nothing is left, and even the newest file was past its bound by more than one interval: runs were missed, or this host's clock is wrong. */
  allLongPast: boolean;
}

/** Whether a new keyring file outlives the gap to the next run at all; without that no run would leave a usable pair. */
export const boundCoversInterval = (boundDays: number, everyHours: number): boolean => boundDays * DAY_MS > everyHours * HOUR_MS + LATE_RUN_MS;

/**
 * Deletes every keyring file, finished or not, that is past the bound or would pass it before the next run. A wrong clock and missed runs look the same from
 * here; the file goes in both cases, because keeping it would break the date given for an erasure. Any other name that holds `witan-keyring-` is a copy.
 */
export function expireKeyringFiles(dir: string, o: { now: Date; boundDays: number; everyHours: number }): Expiry {
  const out: Expiry = { deleted: [], unjudged: [], newest: null, allLongPast: false };
  const now = o.now.getTime();
  const nextRun = now + o.everyHours * HOUR_MS + LATE_RUN_MS;
  let kept = 0;
  let lastBound = -Infinity;
  for (const name of readdirSync(dir).filter((f) => f.includes("witan-keyring-")).sort()) {
    const f = parseKeyringName(name);
    const st = lstatSync(join(dir, name), { throwIfNoEntry: false });
    if (!st) continue;
    // Of a link only the link would go, and the keys it leads to would stay.
    if (!f || f.start > now + FUTURE_MS || !st.isFile()) {
      out.unjudged.push(name);
      continue;
    }
    if (out.newest === null || f.start > out.newest.getTime()) out.newest = new Date(f.start);
    const bound = f.start + Math.min(f.boundDays, o.boundDays) * DAY_MS;
    lastBound = Math.max(lastBound, bound);
    if (bound > nextRun) {
      kept++;
      continue;
    }
    try {
      rmSync(join(dir, name));
      out.deleted.push(name);
    } catch {
      out.unjudged.push(name);
    }
  }
  out.allLongPast = kept === 0 && out.deleted.length > 0 && now - lastBound > o.everyHours * HOUR_MS;
  return out;
}

/** Whether the run before this one is further back than the interval says. */
export const runMissed = (newest: Date | null, o: { now: Date; everyHours: number }): boolean =>
  newest !== null && o.now.getTime() - newest.getTime() > o.everyHours * HOUR_MS + LATE_RUN_MS;

/** Deletes the files a stopped run left unfinished, and names what could not be deleted. Only under the backup lock: a second run's files would look the same. */
export function removePartials(dir: string): string[] {
  return readdirSync(dir).filter((name) => {
    if (!/^witan-(items|keyring)-.*\.age\.partial$/.test(name)) return false;
    try {
      rmSync(join(dir, name), { force: true });
      return false;
    } catch {
      return true;
    }
  });
}

/** The date by which every copy of a keyring file must be destroyed. */
export const destroyBy = (start: Date, boundDays: number): Date => new Date(start.getTime() + boundDays * DAY_MS);
