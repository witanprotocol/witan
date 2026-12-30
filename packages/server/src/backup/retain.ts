// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The files of the backup folder and how long a keyring file may stay there (REQ-CRYPT-061). Everything is judged by the start time in the file's name, never
// by the file's own date: a copy or a sync tool changes that date, and the dump holds the keys as they were when it started.
import { readdirSync, rmSync } from "node:fs";
import { join } from "node:path";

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
const stamp = (at: Date): string => at.toISOString().replace(/\.\d+Z$/, "Z").replace(/[-:]/g, "");

/**
 * `witan-items-<start>-<pair>.age`, and `witan-keyring-<start>-<bound>d-<pair>.age`: the bound in force at the dump is in the name, so a bound raised later
 * keeps no earlier file longer (REQ-CRYPT-061 item 5). The names `witan-items-*` and `witan-keyring-*` are this command's; every other file in the folder is
 * left alone. The copy of the erasure log (STAGE5 S5-1) gets its own name in this folder, `witan-erasure-log*`, and never expires with the keyring files.
 */
export const itemsName = (start: Date, pair: string): string => `witan-items-${stamp(start)}-${pair}.age`;
export const keyringName = (start: Date, boundDays: number, pair: string): string => `witan-keyring-${stamp(start)}-${String(boundDays)}d-${pair}.age`;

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
}

/** Whether a new keyring file outlives the gap to the next run at all; without that no run would leave a usable pair. */
export const boundCoversInterval = (boundDays: number, everyHours: number): boolean => boundDays * DAY_MS > everyHours * HOUR_MS + LATE_RUN_MS;

/** Deletes every keyring file, finished or not, that is past the bound or would pass it before the next run. */
export function expireKeyringFiles(dir: string, o: { now: Date; boundDays: number; everyHours: number }): Expiry {
  const out: Expiry = { deleted: [], unjudged: [] };
  const nextRun = o.now.getTime() + o.everyHours * HOUR_MS + LATE_RUN_MS;
  for (const name of readdirSync(dir).filter((f) => f.startsWith("witan-keyring-")).sort()) {
    const f = parseKeyringName(name);
    if (!f || f.start > o.now.getTime() + FUTURE_MS) {
      out.unjudged.push(name);
      continue;
    }
    if (f.start + Math.min(f.boundDays, o.boundDays) * DAY_MS > nextRun) continue;
    try {
      rmSync(join(dir, name));
      out.deleted.push(name);
    } catch {
      out.unjudged.push(name);
    }
  }
  return out;
}

/** Files a stopped run left unfinished. Only under the backup lock: a second run's files would look the same. */
export function removePartials(dir: string): void {
  for (const name of readdirSync(dir)) {
    if (/^witan-(items|keyring)-.*\.age\.partial$/.test(name)) rmSync(join(dir, name), { force: true });
  }
}

/** The date by which every copy of a keyring file must be destroyed. */
export const destroyBy = (start: Date, boundDays: number): Date => new Date(start.getTime() + boundDays * DAY_MS);
