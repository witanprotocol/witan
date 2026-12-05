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
export const DEFAULT_UNKNOWN_ROW_CAP = 100_000;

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
