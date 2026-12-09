// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Typed builders of the slice 3 admin page records (REQ-AUD-070, 071; plan Task 4). Every reference is an identifier (a person handle, a group or scope ID,
// a client ID, a signing key ID); no builder takes a name, a free-text reason or a setup code (REQ-AUD-011). Each entry is checked against the vocabulary
// when it is built, so a value the table does not allow throws `AuditInputRefused` before any SQL.
import type { GrantAction, GroupId, ScopeId } from "../../admin/api.js";
import type { PersonHandle } from "../../directory/types.js";
import type { ActionId } from "../action-id.js";
import { systemActor, type AuditActor } from "../actor.js";
import type { AuditRef, RefType } from "../record.js";
import { validateEntry, type AuditEntry, type FACTOR_RESET_REASONS, type REASONS } from "../vocabulary.js";

interface Acting {
  actor: AuditActor;
  actionId?: ActionId;
}
export type FactorResetReason = (typeof FACTOR_RESET_REASONS)[number];
export type SigningKeyReason = (typeof REASONS)[number];
export type GrantSelectorKind = "private" | "groups" | "org" | "scope";

const ref = (type: RefType, role: string, id: string): AuditRef => ({ type, role, id });
const subjectRef = (h: PersonHandle): AuditRef => ref("person", "subject", h);
const idOf = (i: { actionId?: ActionId }): { actionId?: ActionId } => (i.actionId ? { actionId: i.actionId } : {});
const built = (e: AuditEntry): AuditEntry => {
  validateEntry(e);
  return e;
};
const person =
  (action: string) =>
  (i: Acting & { subject: PersonHandle }): AuditEntry =>
    built({ ...idOf(i), action, actor: i.actor, refs: [subjectRef(i.subject)] });
const group =
  (action: string) =>
  (i: Acting & { group: GroupId }): AuditEntry =>
    built({ ...idOf(i), action, actor: i.actor, refs: [ref("group", "subject", i.group)] });
const members =
  (action: string) =>
  (i: Acting & { group: GroupId; members: readonly [PersonHandle, ...PersonHandle[]] }): AuditEntry =>
    built({ ...idOf(i), action, actor: i.actor, refs: [ref("group", "subject", i.group), ...i.members.map((m) => ref("person", "member", m))] });
const steward =
  (action: string) =>
  (i: Acting & { subject: PersonHandle; scope: ScopeId }): AuditEntry =>
    built({ ...idOf(i), action, actor: i.actor, refs: [subjectRef(i.subject), ref("scope", "", i.scope)] });
const mapping =
  (action: string) =>
  (i: Acting & { scope: ScopeId; group: GroupId }): AuditEntry =>
    built({ ...idOf(i), action, actor: i.actor, refs: [ref("scope", "subject", i.scope), ref("group", "mapped", i.group)] });

export const adminActions = {
  /** An admin creates a built-in account on the admin page (REQ-PRIN-029): role `member`; the first admin is `accountCreateFirstAdmin`. */
  accountCreate: (i: Acting & { subject: PersonHandle }): AuditEntry =>
    built({ ...idOf(i), action: "account.create", actor: i.actor, refs: [subjectRef(i.subject)], attrs: { role: "member" } }),
  /** A setup code issued, replaced or cancelled by an admin. Never the code or its hash. */
  accountSetupCode: (i: Acting & { subject: PersonHandle; change: "issued" | "replaced" | "cancelled" }): AuditEntry =>
    built({ ...idOf(i), action: "account.setup_code", actor: i.actor, refs: [subjectRef(i.subject)], attrs: { change: i.change } }),
  /** The server voids a code after failed attempts (REQ-PRIN-029 item 4). */
  accountSetupCodeVoided: (i: { actionId?: ActionId; subject: PersonHandle }): AuditEntry =>
    built({ ...idOf(i), action: "account.setup_code", actor: systemActor(), refs: [subjectRef(i.subject)], attrs: { change: "voided" } }),
  accountDisable: person("account.disable"),
  accountEnable: person("account.enable"),
  accountSessionsRevoke: person("account.sessions_revoke"),
  accountRole: (i: Acting & { subject: PersonHandle; change: "granted" | "removed" }): AuditEntry =>
    built({ ...idOf(i), action: "account.role", actor: i.actor, refs: [subjectRef(i.subject)], attrs: { change: i.change } }),
  /** The first password, set on the setup page (REQ-PRIN-029 item 5). */
  passwordSetup: (i: Acting & { subject: PersonHandle }): AuditEntry =>
    built({ ...idOf(i), action: "account.password_change", actor: i.actor, refs: [subjectRef(i.subject)], attrs: { cause: "setup" } }),
  /** An admin reset (REQ-SEC-076 item 3) or the local operator command (REQ-SEC-079): the reason is required for both. */
  factorReset: (i: Acting & { subject: PersonHandle; reason: FactorResetReason; factorsRemoved: number; recoveryCodesRemoved: number }): AuditEntry =>
    built({
      ...idOf(i),
      action: "factor.reset",
      actor: i.actor,
      refs: [subjectRef(i.subject)],
      attrs: { reason: i.reason },
      counts: { factors_removed: i.factorsRemoved, recovery_codes_removed: i.recoveryCodesRemoved },
    }),
  stewardAdd: steward("steward.add"),
  stewardRemove: steward("steward.remove"),
  groupCreate: group("group.create"),
  groupRename: (i: Acting & { group: GroupId }): AuditEntry =>
    built({ ...idOf(i), action: "group.change", actor: i.actor, refs: [ref("group", "subject", i.group)], attrs: { change: "renamed" } }),
  groupDelete: group("group.delete"),
  groupMemberAdd: members("group.member_add"),
  groupMemberRemove: members("group.member_remove"),
  scopeCreate: (i: Acting & { scope: ScopeId }): AuditEntry => built({ ...idOf(i), action: "scope.create", actor: i.actor, refs: [ref("scope", "subject", i.scope)] }),
  scopeChange: (i: Acting & { scope: ScopeId; change: "renamed" | "description" }): AuditEntry =>
    built({ ...idOf(i), action: "scope.change", actor: i.actor, refs: [ref("scope", "subject", i.scope)], attrs: { change: i.change } }),
  scopeMap: mapping("scope.map"),
  scopeUnmap: mapping("scope.unmap"),
  /** An admin approves, blocks or unblocks a registry entry (REQ-AUTHZ-044); `status` is the status it results in. */
  agentStatus: (
    i: Acting & { clientId: string } & ({ change: "approve"; status: "approved" } | { change: "block"; status: "blocked" } | { change: "unblock"; status: "new" | "approved" }),
  ): AuditEntry => built({ ...idOf(i), action: "agent.status", actor: i.actor, refs: [ref("agent", "subject", i.clientId)], attrs: { change: i.change, status: i.status } }),
  /** The server resets an entry whose metadata changed (REQ-PRIN-022): a blocked entry stays blocked, any other becomes new. */
  agentReset: (i: { actionId?: ActionId; clientId: string; status: "new" | "blocked"; grantsRemoved: number }): AuditEntry =>
    built({
      ...idOf(i),
      action: "agent.status",
      actor: systemActor(),
      refs: [ref("agent", "subject", i.clientId)],
      attrs: { change: "reset", status: i.status, cause: "metadata_changed" },
      counts: { grants_removed: i.grantsRemoved },
    }),
  /** One grant added or removed; a change of a grant's actions is a removal and an addition under one action ID (REQ-AUD-071). */
  agentGrant: (
    i: Acting & { clientId: string; effect: "allow" | "deny"; change: "added" | "removed"; actions: readonly [GrantAction, ...GrantAction[]] } & (
        | { selector: Exclude<GrantSelectorKind, "scope"> }
        | { selector: "scope"; scope: ScopeId }
      ),
  ): AuditEntry =>
    built({
      ...idOf(i),
      action: "agent.grant",
      actor: i.actor,
      refs: [ref("agent", "subject", i.clientId), ...(i.selector === "scope" ? [ref("scope", "selector", i.scope)] : [])],
      attrs: { effect: i.effect, change: i.change, selector: i.selector, actions: [...new Set(i.actions)].sort().join("+") },
    }),
  settingOrgName: (i: Acting): AuditEntry => built({ ...idOf(i), action: "setting.org_name", actor: i.actor }),
  /** A rotation by an admin or the local operator: the reason is required for both (REQ-AUD-070, REQ-ADM-071). */
  signingKeyRotate: (i: Acting & { retired: string; newKey?: string; reason: SigningKeyReason }): AuditEntry =>
    built({
      ...idOf(i),
      action: "signing_key.rotate",
      actor: i.actor,
      refs: [ref("signing_key", "retired", i.retired), ...(i.newKey ? [ref("signing_key", "new", i.newKey)] : [])],
      attrs: { reason: i.reason },
    }),
  signingKeyRevoke: (i: Acting & { revoked: string; newKey?: string; wasCurrent: boolean; privatePart: "destroyed" | "provider_disable_outstanding"; reason: SigningKeyReason }): AuditEntry =>
    built({
      ...idOf(i),
      action: "signing_key.revoke",
      actor: i.actor,
      refs: [ref("signing_key", "revoked", i.revoked), ...(i.newKey ? [ref("signing_key", "new", i.newKey)] : [])],
      attrs: { was_current: String(i.wasCurrent), private_part: i.privatePart, reason: i.reason },
    }),
} as const;
