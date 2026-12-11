// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The factor reset, one core for its two callers (plan Task 8, first commit; Kai R2-I1): the admin reset of the admin page (REQ-SEC-076 item 3) inside
// `runAdminAction`, and the local operator command of REQ-SEC-079 (BP-30) inside `withAdminTransaction`. Neither caller writes a removal, revocation,
// notice or audit record of its own. The sealed change is REQ-CRYPT-111 items 10 and 11: every factor and recovery code goes, a pending TOTP enrolment
// goes, and the hold of REQ-SEC-077 item 4 runs from now. The password fields never change (Cass Q16 condition 1); no sealed field records that a reset
// happened (Kai R2-N2, open question 16), the reason belongs to the audit record.
import type { PoolClient } from "pg";
import type { AuditActor } from "../audit/actor.js";
import type { ActionId } from "../audit/action-id.js";
import { adminActions, type FactorResetReason } from "../audit/index.js";
import type { AuditEntry } from "../audit/vocabulary.js";
import type { Sessions } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { PersonHandle } from "../directory/types.js";
import { adminHandles, notify } from "./notices.js";
import { hasPassword, type PersonRecord } from "./record.js";
import type { AccountRecordStore, FloorCollector } from "./store.js";

/** What a reset removed, for the audit record's counts (REQ-AUD-070). */
export interface ResetCounts {
  factorsRemoved: number;
  recoveryCodesRemoved: number;
}

/** A reset of an account awaiting setup: it holds no factor, and a record without a password holds no hold time (REQ-CRYPT-111 item 1). */
export class ResetRefused extends Error {
  constructor() {
    super("refused: awaiting_setup");
  }
}

/**
 * The one sealed change of a reset (REQ-CRYPT-111 items 10 and 11), on the record the caller holds locked. Removes the TOTP factor, every passkey, every
 * recovery code and a pending TOTP enrolment, and sets the time the hold of REQ-SEC-077 item 4 runs from. The holds of the removed factors go with them;
 * the time of the first binding stays, as the next binding is a first binding again and sets it. The WebAuthn user ID is kept for the life of the account.
 */
export function resetFactors(record: PersonRecord, now: Date): ResetCounts {
  if (!hasPassword(record)) throw new ResetRefused();
  const counts = { factorsRemoved: (record.totp ? 1 : 0) + record.passkeys.length, recoveryCodesRemoved: record.recoveryHashes.length };
  record.totp = null;
  record.pendingTotp = null;
  record.passkeys = [];
  record.recoveryHashes = [];
  record.holdEventAt = now.toISOString();
  return counts;
}

export interface ResetDeps {
  store: Pick<AccountRecordStore, "changeWithin">;
  /** With the revokers of `buildApp` registered (OAuth families, authorization codes) where the server runs; the statements below cover a caller without them. */
  sessions: Pick<Sessions, "revokeSessionsFor">;
  clock: Pick<Clock, "now">;
}

/** The caller's transaction: its client and the audit append that is its last statement (REQ-AUD-020). `AdminTx` of `admin/commit.ts` is one. */
export interface ResetTx {
  readonly client: PoolClient;
  append(entries: AuditEntry | readonly AuditEntry[]): Promise<unknown>;
}

export interface ResetOpts {
  actionId?: ActionId;
  /** Runs on the opened record before the change (the admin reset's bound generation): it throws to abandon the action. */
  check?: (record: PersonRecord) => void;
}

export type ResetResult = { kind: "ok"; counts: ResetCounts; generation: number } | { kind: "unavailable" } | { kind: "unreadable" };

/**
 * The whole reset, on the caller's transaction (REQ-SEC-076 item 3, REQ-SEC-079 item 3). In the lock order: the person and record rows (`changeWithin`),
 * then the sessions, then the notices, then the audit append. Every session of the account of every kind ends: page sessions (full, binding and recovery),
 * OAuth session families with their refresh tokens, and outstanding authorization codes. The holder and every admin are told, with the actor's role. A
 * record that does not open, or a key service that is not serving, changes nothing; the caller rolls back.
 */
export async function resetAccountFactors(
  d: ResetDeps,
  tx: ResetTx,
  handle: PersonHandle,
  actor: AuditActor,
  reason: FactorResetReason,
  collector: FloorCollector,
  opts: ResetOpts = {},
): Promise<ResetResult> {
  const now = d.clock.now();
  const changed = await d.store.changeWithin(
    tx.client,
    handle,
    (record) => {
      opts.check?.(record);
      return resetFactors(record, now);
    },
    collector,
  );
  if (changed.kind !== "ok") return changed;
  await revokeEverySession(d, tx.client, handle, now);
  // The reset removed every passkey: their state rows go with them, as on the holder's own removal (enrol.ts). Lock order: the sessions, the passkey state
  // rows, the notices.
  await tx.client.query("delete from passkey_state where person_handle = $1", [handle]);
  const recipients = [...new Set([handle, ...(await adminHandles(tx.client))])];
  await notify(tx.client, { recipients, subject: handle, kind: "factors_reset", actorRole: actor.kind === "local_operator" ? "local_operator" : "admin", at: now });
  await tx.append(
    adminActions.factorReset({
      ...(opts.actionId ? { actionId: opts.actionId } : {}),
      actor,
      subject: handle,
      reason,
      factorsRemoved: changed.value.factorsRemoved,
      recoveryCodesRemoved: changed.value.recoveryCodesRemoved,
    }),
  );
  return { kind: "ok", counts: changed.value, generation: changed.record.generation };
}

/** Every session of the account, on the caller's transaction: the page sessions and the registered revokers, then the OAuth rows for a caller that registered none. */
export async function revokeEverySession(d: ResetDeps, db: PoolClient, handle: PersonHandle, now: Date): Promise<void> {
  await d.sessions.revokeSessionsFor(handle, db);
  await db.query("update oauth_sessions set revoked_at = $2 where revoked_at is null and person_id = (select id from persons where person_handle = $1)", [handle, now]);
  await db.query("update oauth_codes set used_at = coalesce(used_at, $2) where person_id = (select id from persons where person_handle = $1)", [handle, now]);
}
