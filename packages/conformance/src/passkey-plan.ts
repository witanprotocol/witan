// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-040 (l) (spec/security/conformance-cases.md): how the harness spreads the S failed assertions of one source over passkey sign-in attempts of at most A - 1
// failed assertions each, so that no attempt reaches its own limit A, while the source reaches its limit S (REQ-SEC-075 item 3, REQ-SEC-074 item 8). Where A is 1
// (decision of 2026-12-09) an attempt holds one failed assertion each and every failure ends its attempt, so the spread is S attempts of one and no attempt stays open.

/**
 * The failed assertions of each attempt, in order. Each attempt holds at most A - 1, and when the server declares a bound on the attempts one source can hold open,
 * the attempts stay under it with room left for the final fresh attempt that carries the correct assertion ("staying under the declared bound on open attempts").
 * Throws where the declared values cannot be met without an attempt expiring in between: the case then names the declaration and does not guess.
 */
export function planSpread(o: { S: number; A: number; openBound?: number }): number[] {
  if (o.S <= 0) return [];
  if (o.A < 1) throw new Error(`the declared A of ${String(o.A)} leaves no assertion per attempt: S failed assertions cannot be spread over attempts`);
  const per = Math.max(1, o.A - 1);
  const attempts: number[] = [];
  for (let left = o.S; left > 0; left -= per) attempts.push(Math.min(per, left));
  // An attempt that holds A failed assertions is closed (REQ-SEC-074 item 8): only attempts below A stay open and count toward the bound.
  if (o.A > 1 && o.openBound !== undefined && attempts.length > o.openBound - 1) {
    throw new Error(`S = ${String(o.S)} failed assertions over attempts of at most ${String(per)} need ${String(attempts.length)} open attempts, and the server allows ${String(o.openBound)} open attempts per source with one left for the final attempt: the declared test values cannot be met without an attempt expiring`);
  }
  return attempts;
}
