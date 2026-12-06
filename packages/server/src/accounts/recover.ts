// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A recovery code at sign-in and the recovery session it starts (REQ-SEC-077 items 3 to 5, REQ-SEC-075 item 1, REQ-SEC-016, REQ-CRYPT-111 item 8;
// BP-26 Task 13). A code is checked only after the account's correct password, in place of the second factor, and counts on the factor counter that
// TOTP codes use. The whole attempt is ONE `changeRecord` transaction: the persons row and the record row `for update`, then the guard row (wait and count
// as one step), the attempt, the new recovery session, the revocation of every other session, the notices, and the audit records as the last statement.
// The presented code is compared with the hashes of the record read under that lock inside `mutate`, never with a record read earlier (Cass PI2), so two
// sign-ins that present one unused code at once start at most one session. A fault anywhere rolls all of it back.
//
// On success the code and every other unused code of the set are gone and a new set is sealed in the same change; the set is handed back to the one caller
// that renders it, in the response of the sign-in itself. No authorization code, access token, refresh token or device token is issued here, and the
// session is the limited `recovery` kind: it ends 10 minutes after it starts and `getPageSession` never returns it.
import type { PoolClient } from "pg";
import { actions, AuditUnavailable, pageActor, type AuditEntry } from "../audit/index.js";
import type { Audit } from "../audit/index.js";
import type { PageSession, Sessions } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { PersonHandle } from "../directory/types.js";
import type { Guard } from "./guard.js";
import { adminHandles, notify } from "./notices.js";
import { matchCode, newRecoverySet } from "./recovery.js";
import type { SigninAttempts } from "./signin.js";
import type { AccountRecordStore } from "./store.js";
import { epochHolds, type VerifiedEpoch } from "./issue.js";

/** A recovery session ends at most 10 minutes after it starts (REQ-SEC-077 item 4); `expires_at` is set once, here. */
export const RECOVERY_SESSION_MS = 10 * 60 * 1000;

export interface RecoverDeps {
  store: AccountRecordStore;
  guard: Pick<Guard, "factorGate" | "factorFailed" | "factorSucceeded" | "markFactorCapPending" | "retryFactorCap" | "signinCompleted">;
  sessions: Pick<Sessions, "createPageSession" | "revokeOtherSessions" | "revokeSessionsFor">;
  /** The attempt that the correct password made (the code page); absent when the code came with the password on one form. */
  attempts?: Pick<SigninAttempts, "consume">;
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit">;
  clock: Clock;
}

export type RecoverOutcome =
  | { kind: "ok"; session: PageSession & { cookie: string }; codes: string[] }
  /** A wrong code (or one already used): counted on the factor counter. */
  | { kind: "wrong" }
  /** A wait is in force: the code was not checked and nothing was counted. */
  | { kind: "refused" }
  | { kind: "unavailable" };

/** Thrown inside `mutate` to end the transaction with nothing committed, and caught by `recoverSignin`. */
class Stop extends Error {
  constructor(
    readonly outcome: "wrong" | "refused",
    /** The refusal is a cap whose disable did not commit: the caller tries that disable again once this transaction is over. */
    readonly pendingCap = false,
  ) {
    super(outcome);
  }
}

type Attempted = { won: false; audit: AuditEntry[] } | { won: true; session: PageSession & { cookie: string }; codes: string[]; audit: AuditEntry[] };

/**
 * One recovery-code attempt of an account whose password was just verified. `attemptId` is the sign-in attempt to use up, when the code came on the second
 * page; `verifiedEpoch` is the password epoch the check saw: the record, locked here, must still hold it, or the attempt ends as a wrong password and no
 * recovery session is issued (REQ-CRYPT-111 item 11, threat model AB66).
 */
export async function recoverSignin(
  d: RecoverDeps,
  handle: PersonHandle,
  code: string,
  ctx: {
    attemptId?: string;
    verifiedEpoch: VerifiedEpoch;
    /** Says, on this transaction and under the person lock, that the password the sign-in verified is still the account's and the account is still active (S1). */
    credentialUnchanged?: (tx: PoolClient) => Promise<boolean>;
  },
): Promise<RecoverOutcome> {
  try {
    const r = await d.store.changeRecord<Attempted>(
      handle,
      async (record, tx: PoolClient): Promise<Attempted> => {
        const now = d.clock.now();
        // A password changed or an account disabled since the sign-in verified it ends the attempt before anything is checked or counted (S1).
        if (!epochHolds(record, ctx.verifiedEpoch)) throw new Stop("wrong");
        if (ctx.credentialUnchanged && !(await ctx.credentialUnchanged(tx))) throw new Stop("wrong");
        // Lock order: persons, record (changeRecord), the guard row, the attempt, the sessions, the notices, then the audit append.
        const gate = await d.guard.factorGate(tx, handle);
        if (!gate.ok) throw new Stop("refused", gate.pendingCap);
        const at = matchCode(record.recoveryHashes, handle, code);
        if (at < 0) {
          // A wrong recovery code counts on the counter TOTP codes use, so it can be the failure that reaches the cap and disables the TOTP factor.
          return { won: false, audit: await d.guard.factorFailed(tx, handle, gate, record, d.sessions) };
        }
        if (ctx.attemptId !== undefined && (!d.attempts || !(await d.attempts.consume(tx, ctx.attemptId)))) throw new Stop("wrong");
        // The used code and every other unused code of the set end here; the new set is sealed in this same change (REQ-SEC-077 item 3).
        const set = newRecoverySet(handle);
        record.recoveryHashes = set.hashes;
        // The hold of REQ-SEC-077 item 4 runs from now: a factor bound after this is held back from the freshness window of an admin or a steward.
        record.holdEventAt = now.toISOString();
        await d.guard.factorSucceeded(tx, handle);
        // The sign-in is complete once this transaction commits: the longest-wait flag of a re-enable ends in it, so that a failure of that write cannot
        // come after the new codes were committed and the old ones are void (S6).
        await d.guard.signinCompleted({ kind: "person", key: handle }, tx);
        const session = await d.sessions.createPageSession(handle, { kind: "recovery", expiresAt: new Date(now.getTime() + RECOVERY_SESSION_MS) }, tx);
        await d.sessions.revokeOtherSessions(handle, session.id, tx);
        await notify(tx, { recipients: [handle, ...(await adminHandles(tx))], subject: handle, kind: "recovery_used", actorRole: "holder", at: now });
        const actor = pageActor(session);
        return {
          won: true,
          session,
          codes: set.codes,
          audit: [actions.accountRecovery({ actor, subject: handle }), actions.recoveryCodesIssue({ actor, subject: handle, cause: "after_recovery" })],
        };
      },
      {
        audit: d.audit,
        entries: (v) => v.audit,
        // A wrong code that reaches the cap, and whose disable cannot be recorded, is answered as a wrong code and leaves the cap pending (REQ-AUD-023).
        deferOnRefusal: (v) => (!v.won && v.audit.length > 0 ? (tx) => d.guard.markFactorCapPending(tx, handle) : null),
      },
    );
    if (r.kind === "deferred") return { kind: "wrong" };
    if (r.kind !== "ok") return { kind: "unavailable" };
    return r.value.won ? { kind: "ok", session: r.value.session, codes: r.value.codes } : { kind: "wrong" };
  } catch (e) {
    if (e instanceof Stop) {
      if (e.pendingCap) await d.guard.retryFactorCap(handle, { accounts: d.store, sessions: d.sessions }).catch(() => false);
      return { kind: e.outcome };
    }
    if (e instanceof AuditUnavailable) return { kind: "unavailable" };
    throw e;
  }
}
