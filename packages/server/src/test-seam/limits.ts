// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Test-only: GET /__test/limits declares the values the throttles and the short-lived states run on in this test build, so TC-AUTH-030 and 039 can
// size their runs without guessing (REQ-SEC-068 item 4). Content-free: numbers only. The throttle values reach the server only through the test entry
// point's argument; the release build has no setting for them.
import type { FastifyInstance } from "fastify";
import type { ToolLimits } from "../config.js";
import { CHALLENGE_SECONDS, PENDING_TOTP_SECONDS, RECOVERY_SESSION_SECONDS } from "../accounts/lifetimes.js";
import { longestWait, type ThrottleConfig } from "../accounts/waits.js";
import { HOLD_MS } from "../accounts/hold.js";
import { PASSKEY_SIGNINS_PER_SOURCE } from "../accounts/passkey-signin.js";
import { FRESH_WINDOW_MS } from "../auth/sessions.js";

export interface LimitsDeps {
  /** What the test build's throttles run on. */
  throttle: ThrottleConfig;
  /** What the release configuration would run on (the longest wait of REQ-SEC-062 item 1, read from the declared configuration). */
  productionThrottle: ThrottleConfig;
  /** The hold after the first binding in this build, in seconds (the recovery hold is always 24 hours). Absent: 24 hours. */
  firstBindingHoldSeconds?: number;
  /** The failed setup attempts after which a setup code is voided (REQ-PRIN-029 item 4.3), handed in by the entry point so this module imports no account code. */
  setupVoidFailures?: number;
  /** The tool call limits the server reads on every call; `POST /__test/tool-limits` changes this object. */
  toolLimits?: ToolLimits;
}

/** The tool call limits of the test build: out of the way of every case but the one that lowers them (TC-LEAK-079). */
export const testToolLimits = (): ToolLimits => ({ callsPerMinute: 1_000_000, callsPerDay: 1_000_000, writesPerMinute: 1_000_000, writesPerDay: 1_000_000, rejectsPerHour: 1_000_000, deletesPerHour: 1_000_000 });

/** The answer. `N` is 1: a wait applies from the first failure on one account (the schedule's first entry). The factor counter shares the schedule. */
export function limitsOf(d: LimitsDeps) {
  const waits = d.throttle.waitsSeconds;
  const at = (i: number): number | undefined => (i < waits.length ? waits[i] : undefined);
  return {
    N: 1,
    M: d.throttle.sourceFailureLimit,
    L: d.throttle.maxFailures,
    firstWaitSeconds: waits[0] ?? 0,
    // The wait after failure N + 1 and N + 2: declared only when the schedule has an entry for it (the last entry repeats, and a repeated wait is not a new one).
    ...(at(1) !== undefined ? { secondWaitSeconds: at(1) } : {}),
    ...(at(2) !== undefined ? { thirdWaitSeconds: at(2) } : {}),
    longestWaitSeconds: longestWait(waits),
    pendingTotpSeconds: PENDING_TOTP_SECONDS,
    recoverySessionSeconds: RECOVERY_SESSION_SECONDS,
    freshnessSeconds: FRESH_WINDOW_MS / 1000,
    // The two holds on a password change after a factor is bound (REQ-SEC-080 items 4 and 5): after a recovery (always 24 hours) and after the first binding
    // (shortened in the test build, below the 24 hour page session, so a case can cross it with the seam clock and the two differ).
    recoveryHoldSeconds: HOLD_MS / 1000,
    firstBindingHoldSeconds: d.firstBindingHoldSeconds ?? HOLD_MS / 1000,
    challengeSeconds: CHALLENGE_SECONDS,
    // The failed setup attempts after which a setup code is voided (REQ-PRIN-029 item 4.3): TC-AUTH-052 and TC-CRYPT-036 (e) read it (slice 3).
    ...(d.setupVoidFailures !== undefined ? { setupVoidFailures: d.setupVoidFailures } : {}),
    productionLongestWaitSeconds: longestWait(d.productionThrottle.waitsSeconds),
    // Slice 2d (decision #286): passkey sign-in with no name. Every refusal uses up its attempt, so an attempt holds one assertion (A = 1); the source
    // limit is the shared one (S); a source holds at most `openAttempts` live attempts.
    passkeySignIn: { A: 1, S: d.throttle.sourceFailureLimit, openAttempts: PASSKEY_SIGNINS_PER_SOURCE },
    // The factor counter's own values, only when they differ from the password counter's (it runs on the same wait schedule).
    ...(d.throttle.factorMaxFailures !== undefined && d.throttle.factorMaxFailures !== d.throttle.maxFailures
      ? {
          factor: {
            N: 1,
            L: d.throttle.factorMaxFailures,
            firstWaitSeconds: waits[0] ?? 0,
            ...(at(1) !== undefined ? { secondWaitSeconds: at(1) } : {}),
            ...(at(2) !== undefined ? { thirdWaitSeconds: at(2) } : {}),
            longestWaitSeconds: longestWait(waits),
          },
        }
      : {}),
  };
}

export function registerLimits(app: FastifyInstance, d: LimitsDeps): void {
  app.get("/__test/limits", async () => limitsOf(d));
  // `{"callsPerMinute": n}` lowers the limit on every call of one person through one agent, `{"deletesPerHour": n}` the one on its calls of `brain_delete`; a
  // limit that is not named gets the test build's own value back, so `{}` puts all of them back.
  app.post("/__test/tool-limits", async (req, reply) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const known = (k: string, n: unknown): boolean => (k === "callsPerMinute" || k === "deletesPerHour") && Number.isInteger(n) && (n as number) > 0;
    if (!d.toolLimits || !Object.entries(body).every(([k, n]) => known(k, n))) return reply.code(400).send({ error: "bad_request" });
    Object.assign(d.toolLimits, testToolLimits(), body);
    return reply.code(204).send();
  });
}
