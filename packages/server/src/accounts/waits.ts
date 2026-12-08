// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The wait schedule and limits of password sign-in throttling (REQ-SEC-062). Pure: no clock, no database.

/** The values the throttle runs on. The release entry point builds it from production configuration only; the test entry point may pass short values. */
export interface ThrottleConfig {
  /** Seconds to wait after the 1st, 2nd, ... consecutive failure on one account; the last entry repeats. Non-decreasing. */
  waitsSeconds: readonly number[];
  /** Consecutive failures on one account after which password sign-in is disabled (REQ-SEC-062 item 3; at most 100). */
  maxFailures: number;
  /**
   * Consecutive wrong codes on one account after which its TOTP factor is disabled (REQ-SEC-075 item 1). Absent: the same number as `maxFailures`.
   * The release configuration never sets it; the test entry point sets a lower one so a case can tell the two counters apart.
   */
  factorMaxFailures?: number;
  /** Failed attempts from one source, across all accounts, within one counting window, after which the source is refused unchecked. */
  sourceFailureLimit: number;
  /** How long the counters of unknown names and of a source live (REQ-CRYPT-111 item 3). */
  counterWindowSeconds: number;
  /** The most rows of unknown names the guard keeps; past it new unknown names share one row. Absent: `DEFAULT_UNKNOWN_ROW_CAP`. */
  unknownRowCap?: number;
  /** Peers whose `X-Forwarded-For` is believed: exact addresses or CIDR ranges. Default none. */
  trustedProxies: readonly string[];
}

/** In production configuration the longest wait is at least one hour (REQ-SEC-062 item 1). */
export const MIN_LONGEST_WAIT_SECONDS = 3600;
export const DEFAULT_WAITS_SECONDS: readonly number[] = [30, 60, 120, 240, 480, 960, 1920, 3600];
export const MAX_FAILURES_LIMIT = 100;
/**
 * The cap on rows of unknown names (REQ-CRYPT-111 item 3). It is soft (decision 262): it bounds the table's growth, it is not a strict limit. Every
 * reservation checks it against a count the guard keeps in memory, with no statement and no lock (so a new unknown name waits on nothing a known name does
 * not); the guard adds its own new rows to that count as they commit, and recounts with a bounded scan every `UNKNOWN_RECOUNT_MS` and right after each
 * expiry; until its first recount succeeds the count is unknown and every new unknown name shares the overflow row. So with one serving instance the
 * table holds at most the cap, plus the one shared overflow row, plus the reservations of new names in flight together on it, which the hash gate bounds
 * (at most 8 places run at once, `defaultHashGate`): 100,009 rows at the default. Each instance learns of the rows the others add only at its next
 * successful recount, so where several instances serve at once (a rolling start, or more than one replica) the table may exceed that bound by, per other
 * instance, the new unknown-name rows it admits after this instance's last successful recount (decisions 265 and 267). While recounts succeed on schedule that is
 * the admissions of one recount interval; while they fail it spans several intervals, but each guard stops at the cap by its own count, which covers every
 * row it admitted that is still kept, so the excess over the cap, in rows still kept, is at most the cap per other instance, an amount that does not
 * grow with the names an attacker tries. Admission is not closed against a stale count: the cap stays a limit on table growth, not a strict one
 * (REQ-CRYPT-111 item 3, informative note).
 * No lock across instances keeps them closer.
 */
export const DEFAULT_UNKNOWN_ROW_CAP = 100_000;
/** How often the guard recounts the rows of unknown names (decision 262: every 5 to 10 seconds). */
export const UNKNOWN_RECOUNT_MS = 5_000;

export const longestWait = (waits: readonly number[]): number => waits[waits.length - 1] ?? 0;

/** The wait that follows the `failures`-th consecutive failure; the longest wait after a re-enable until the next sign-in (REQ-SEC-062 item 3). */
export function waitAfter(failures: number, waits: readonly number[], longest: boolean): number {
  if (longest) return longestWait(waits);
  return waits[Math.min(Math.max(failures, 1), waits.length) - 1] ?? 0;
}

/** Throws unless these waits may run in production: positive integers, non-decreasing, the longest at least one hour. */
export function assertProductionWaits(waits: readonly number[]): void {
  if (waits.length === 0 || !waits.every((w, i) => Number.isInteger(w) && w >= 1 && (i === 0 || w >= (waits[i - 1] as number)))) {
    throw new Error("WITAN_SIGNIN_WAITS_SECONDS must be a non-decreasing list of whole seconds, each at least 1");
  }
  if (longestWait(waits) < MIN_LONGEST_WAIT_SECONDS) {
    throw new Error(`WITAN_SIGNIN_WAITS_SECONDS: the longest wait must be at least ${MIN_LONGEST_WAIT_SECONDS} seconds (REQ-SEC-062 item 1)`);
  }
}
