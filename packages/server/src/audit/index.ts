// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
/**
 * The audit log's interface for the rest of the server (BP-27 Task 12). Slice 2b's actions, and every later one, write their records through this
 * file and import nothing else of the append path (an import scan in `test/audit/interface.test.ts` holds that).
 *
 * How an action writes its record (REQ-AUD-020, REQ-AUD-022):
 *
 *  1. Run the effect and the record in ONE transaction through `withAuditedTx(audit, pool, work, opts?)`. It reads the chain floor before the
 *     snapshot, starts the transaction at `REPEATABLE READ` (or at `opts.begin`, for a caller that must keep its own row-level security settings),
 *     raises the floor after the commit, and runs the whole `work` again on a log collision (`40001`, or `23505` on the log's primary key), at most 3
 *     times, then throws `AuditUnavailable`. So `work` MUST be re-runnable from its access checks.
 *  2. Inside `work`, `tx.append(entry)` is the LAST statement on the client. A statement after it throws `AuditOrderViolation`. Lock order of the
 *     whole server: row-level security settings, re-check, keyring step, state change, read log, notices, session revocation, audit append.
 *  3. A caller that owns its transaction shape (the transition pool, a guard row transaction) does the same by hand: `audit.beginFloor()`, then
 *     `audit.append(client, floorRead, entry)` as the last statement, then its own `commit` (or `rollback`), then `audit.afterCommit(head)`. `audit.append`
 *     takes a client inside a transaction, never a pool: it refuses (`AuditOrderViolation`) with nothing written when the audit lock is not held by the
 *     client's transaction. After `append` the client is guarded (any statement but `commit` or `rollback` is refused); the guard is lifted by the
 *     `commit` or `rollback` itself, so a client the caller keeps is usable again.
 *  4. `AuditUnavailable` means the action failed with no effect: `unavailable` on MCP, an error page on a page.
 *
 * The entries come from `actions`, builders over the vocabulary (`vocabulary.ts`): every reference, attribute and count of an action is a typed field,
 * and every value is checked again when the entry is built. An actor comes from a verified context only (`mcpActor`, `pageActor`, `systemActor`,
 * `localOperatorActor`). The records of an action a cause started (`versionSystemReject`, `versionWithhold`, `actionFailed`) take the ID of the action
 * that caused them and have no other way to get one.
 *
 * Not in this interface, on purpose: the erasure sign-in block is `withErasureBlock` at `directory.facts` (Task 7), so no sign-in path calls anything
 * here; and the rule that disables a factor or a password after too many failures belongs to the code that owns each counter.
 */
import { createActors, OI34, type AuditActor } from "./actor.js";
import { validateEntry, type AuditEntry } from "./vocabulary.js";
import type { ActionId } from "./action-id.js";
import type { FactorRef } from "./factor-ref.js";
import type { PersonHandle } from "../directory/types.js";
import type { AuditRef, RefType } from "./record.js";

export { withAuditedTx } from "./tx.js";
export { withAuditRetries } from "./retries.js";
export type { AuditedTxOptions, TxAudit } from "./tx.js";
export type { Audit, AppendedHead, FloorRead } from "./append.js";
export { AuditUnavailable, AuditOrderViolation } from "./errors.js";
export { AuditInputRefused, validateEntry } from "./vocabulary.js";
export type { AuditEntry } from "./vocabulary.js";
export type { ActionId } from "./action-id.js";
export { mcpActor, pageActor, systemActor } from "./actor.js";
export type { AuditActor, AuditPageSession, FullPageSession, RecoveryPageSession } from "./actor.js";
export { factorRefFromStore, newFactorRef } from "./factor-ref.js";
export type { FactorRef } from "./factor-ref.js";
export { auditFirst, AuditSecondRecordMissing } from "./keyring-first.js";
export type { AuditFirstInput } from "./keyring-first.js";
export { advance, markInProgress, versionsDeletedBy } from "./in-progress.js";
export { adminActions } from "./actions/admin.js";
export type { FactorResetReason, GrantSelectorKind, SigningKeyReason } from "./actions/admin.js";
export type { InProgress, InProgressKind, ResumeRow, Resumer } from "./in-progress.js";

const actors = createActors({ oi34: OI34 });
/** The actor of a `witan` command run on the host, under the OI-34 ruling in force. Throws `LocalOperatorUnavailable` when the operating system user is unknown. */
export const localOperatorActor = (): AuditActor => actors.localOperatorActor();

const ref = (type: RefType, role: string, id: string): AuditRef => ({ type, role, id });
const subjectRef = (handle: PersonHandle): AuditRef => ref("person", "subject", handle);
const built = (e: AuditEntry): AuditEntry => {
  validateEntry(e);
  return e;
};

interface Acting {
  actor: AuditActor;
  /** The action's ID when a record the action causes is written in the same transaction (the ID `tx.newActionId()` gave). Absent: `append` makes one. */
  actionId?: ActionId;
}
const idOf = (i: { actionId?: ActionId }): { actionId?: ActionId } => (i.actionId ? { actionId: i.actionId } : {});
/** REQ-WRT-014 item 2: the attribute `self` exists only on a self-confirmation, and then it is the string `true`. */
const selfAttr = (i: { self?: boolean }): { attrs?: { self: string } } => (i.self === true ? { attrs: { self: "true" } } : {});

/** Typed builders of the entries `tx.append` and `audit.append` take. Each throws `AuditInputRefused` for a value the vocabulary does not allow. */
export const actions = {
  /** A reviewer publishes a pending version, optionally superseding the one it replaces (REQ-AUD-070). */
  versionApprove: (i: Acting & { published: string; superseded?: string; targetScope: string; self?: boolean }): AuditEntry =>
    built({
      ...idOf(i),
      action: "version.approve",
      actor: i.actor,
      refs: [ref("version", "published", i.published), ...(i.superseded ? [ref("version", "superseded", i.superseded)] : []), ref("scope", "target", i.targetScope)],
      ...selfAttr(i),
    }),
  /** For a proposal (`pending`), or for a hidden version that somebody asks back (`withheld`, REQ-SEC-053): then the record never names its scope. */
  versionDeclassify: (i: Acting & ({ pending: string } | { withheld: string }) & { sourceScope: string; self?: boolean }): AuditEntry =>
    built({ ...idOf(i), action: "version.declassify", actor: i.actor, refs: ["pending" in i ? ref("version", "pending", i.pending) : ref("version", "withheld", i.withheld), ref("scope", "source", i.sourceScope)], ...selfAttr(i) }),
  /** The writer erases a version in their private scope (T7). The versions of others that go back because of it have records of their own. */
  versionDelete: (i: Acting & { deleted: string; scope: string }): AuditEntry =>
    built({ ...idOf(i), action: "version.delete", actor: i.actor, refs: [ref("version", "deleted", i.deleted), ref("scope", "", i.scope)] }),
  /** A hidden version comes back to its scope (REQ-SEC-053). `status` is what it is now. */
  versionRestore: (i: Acting & { restored: string; scope: string; status: "published" | "superseded" }): AuditEntry =>
    built({ ...idOf(i), action: "version.restore", actor: i.actor, refs: [ref("version", "restored", i.restored), ref("scope", "", i.scope)], attrs: { status: i.status } }),
  /** A steward asks for a hidden version back, and somebody else has to agree. One for each time, with its own `action_id`. */
  versionRestoreRequest: (i: Acting & { withheld: string; scope: string }): AuditEntry =>
    built({ ...idOf(i), action: "version.restore_request", actor: i.actor, refs: [ref("version", "withheld", i.withheld), ref("scope", "", i.scope)] }),
  versionReject: (i: Acting & { returned: string; targetScope: string }): AuditEntry =>
    built({ ...idOf(i), action: "version.reject", actor: i.actor, refs: [ref("version", "returned", i.returned), ref("scope", "target", i.targetScope)] }),
  /** The rejection of a declassification by a source steward, or of a request to bring a hidden version back: names the source scope, never the target (REQ-AUD-071). */
  versionDeclassifyReject: (i: Acting & ({ returned: string } | { withheld: string }) & { sourceScope: string }): AuditEntry =>
    built({ ...idOf(i), action: "version.declassify_reject", actor: i.actor, refs: ["returned" in i ? ref("version", "returned", i.returned) : ref("version", "withheld", i.withheld), ref("scope", "source", i.sourceScope)] }),

  /** `factor` is the random reference of the factor row (`newFactorRef`), never a credential ID or nickname. */
  factorBind: (i: Acting & { subject: PersonHandle; factor: FactorRef; kind: "totp" | "passkey" }): AuditEntry =>
    built({ ...idOf(i), action: "factor.bind", actor: i.actor, refs: [subjectRef(i.subject), ref("factor", "", i.factor)], attrs: { kind: i.kind } }),
  factorRemove: (i: Acting & { subject: PersonHandle; factor: FactorRef; kind: "totp" | "passkey" }): AuditEntry =>
    built({ ...idOf(i), action: "factor.remove", actor: i.actor, refs: [subjectRef(i.subject), ref("factor", "", i.factor)], attrs: { kind: i.kind } }),
  /** `reason` is required for an admin and the local operator and never written for provider staff (REQ-AUD-070); the admin path uses `adminActions.factorReset`. */
  factorReset: (i: Acting & { subject: PersonHandle; reason?: "factors_lost" | "factors_compromised" | "other"; factorsRemoved?: number; recoveryCodesRemoved?: number }): AuditEntry =>
    built({
      ...idOf(i),
      action: "factor.reset",
      actor: i.actor,
      refs: [subjectRef(i.subject)],
      ...(i.reason ? { attrs: { reason: i.reason } } : {}),
      counts: { ...(i.factorsRemoved !== undefined ? { factors_removed: i.factorsRemoved } : {}), ...(i.recoveryCodesRemoved !== undefined ? { recovery_codes_removed: i.recoveryCodesRemoved } : {}) },
    }),
  /** The server disables a TOTP factor after too many failures (actor `system`). */
  factorDisable: (i: { actionId?: ActionId; subject: PersonHandle; factor: FactorRef; kind: "totp" }): AuditEntry =>
    built({ ...idOf(i), action: "factor.disable", actor: actors.systemActor(), refs: [subjectRef(i.subject), ref("factor", "", i.factor)], attrs: { kind: i.kind } }),
  recoveryCodesIssue: (i: Acting & { subject: PersonHandle; cause: "first_factor" | "requested" | "after_recovery" }): AuditEntry =>
    built({ ...idOf(i), action: "recovery_codes.issue", actor: i.actor, refs: [subjectRef(i.subject)], attrs: { cause: i.cause } }),
  /** Made in the transaction that carries the recovery's effect; the actor is `pageActor(recoverySession)`. */
  accountRecovery: (i: Acting & { subject: PersonHandle }): AuditEntry => built({ ...idOf(i), action: "account.recovery", actor: i.actor, refs: [subjectRef(i.subject)] }),

  /** The server disables password sign-in after too many failures (actor `system`). */
  accountPasswordDisable: (i: { actionId?: ActionId; subject: PersonHandle }): AuditEntry =>
    built({ ...idOf(i), action: "account.password_disable", actor: actors.systemActor(), refs: [subjectRef(i.subject)] }),
  /** `witan reenable` and the admin page; it has no attribute and no free-text reason (REQ-SEC-062 item 4). */
  accountPasswordReenable: (i: Acting & { subject: PersonHandle }): AuditEntry => built({ ...idOf(i), action: "account.password_reenable", actor: i.actor, refs: [subjectRef(i.subject)] }),
  /** First-run setup creates the first admin (OI-35); the actor is the local operator. */
  accountCreateFirstAdmin: (i: Acting & { subject: PersonHandle }): AuditEntry =>
    built({ ...idOf(i), action: "account.create", actor: i.actor, refs: [subjectRef(i.subject)], attrs: { role: "admin" } }),
  /** The holder's own change on the page of REQ-SEC-081, or the new password paired with the removal of the last factor. No password, hash or length. */
  passwordChange: (i: Acting & { subject: PersonHandle; cause: "holder" | "last_factor_removed" | "setup" }): AuditEntry =>
    built({ ...idOf(i), action: "account.password_change", actor: i.actor, refs: [subjectRef(i.subject)], attrs: { cause: i.cause } }),
  /** The cutover of the one-time directory seal (REQ-CRYPT-129 item 7). The server runs it on its own, so the actor is `system`; `actionId` is the upgrade's. */
  deploymentUpgrade: (i: { actionId?: ActionId; step: "seal_builtin_directory"; accounts: number; groups: number }): AuditEntry =>
    built({ ...idOf(i), action: "deployment.upgrade", actor: actors.systemActor(), attrs: { step: i.step }, counts: { accounts: i.accounts, groups: i.groups } }),
  /** `witan setup client`: the client ID is the only text of the client (REQ-PRIN-035 item 4); `fields` is for a change and is sorted by the caller's `CLIENT_FIELDS` order. */
  clientRegister: (i: Acting & { clientId: string; level: "A1" | "A2" | "A3" | "A4"; redirectUris: number; fields?: readonly ("auth_method" | "name" | "redirect_uris")[] }): AuditEntry =>
    built({
      ...idOf(i),
      action: "client.register",
      actor: i.actor,
      refs: [ref("agent", "subject", i.clientId)],
      attrs: { change: i.fields ? "changed" : "added", level: i.level, ...(i.fields ? { fields: [...i.fields].sort().join("+") } : {}) },
      counts: { redirect_uris: i.redirectUris },
    }),
  /** `witan read-audit`: written before the command writes any record (REQ-CRYPT-131). */
  readAuditRead: (i: Acting & { subject?: PersonHandle; from?: string; to?: string }): AuditEntry =>
    built({
      ...idOf(i),
      action: "read_audit.read",
      actor: i.actor,
      refs: i.subject === undefined ? [] : [subjectRef(i.subject)],
      attrs: { ...(i.from === undefined ? {} : { from: i.from }), ...(i.to === undefined ? {} : { to: i.to }) },
    }),
  accountEmail: (i: Acting & { subject: PersonHandle; change: "set" | "changed" | "removed" | "confirmed" }): AuditEntry =>
    built({ ...idOf(i), action: "account.email", actor: i.actor, refs: [subjectRef(i.subject)], attrs: { change: i.change } }),
  accountDisplayName: (i: Acting & { subject: PersonHandle; change: "set" | "changed" | "removed" }): AuditEntry =>
    built({ ...idOf(i), action: "account.display_name", actor: i.actor, refs: [subjectRef(i.subject)], attrs: { change: i.change } }),

  // Records an earlier action caused. They carry the causing action's ID, which is required and the only way to get one.
  versionSystemReject: (i: { actionId: ActionId; returned: string; targetScope: string; cause: "source_removed" | "source_withdrawn" | "rollback" }): AuditEntry =>
    built({
      actionId: i.actionId,
      action: "version.system_reject",
      actor: actors.systemActor(),
      refs: [ref("version", "returned", i.returned), ref("scope", "target", i.targetScope)],
      attrs: { cause: i.cause },
    }),
  versionWithhold: (i: { actionId: ActionId; withheld: readonly [string, ...string[]] }): AuditEntry =>
    built({ actionId: i.actionId, action: "version.withhold", actor: actors.systemActor(), refs: i.withheld.map((v) => ref("version", "withheld", v)) }),
  /** The action named by `failedAction` was started and did not complete; `actor` is the failed action's actor. */
  actionFailed: (i: { actionId: ActionId; actor: AuditActor; failedAction: string }): AuditEntry =>
    built({ actionId: i.actionId, action: "action.failed", actor: i.actor, attrs: { failed_action: i.failedAction } }),
  // end of caused records
} as const;
