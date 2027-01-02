// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// T4, in three forms (REQ-WRT-022, 040, 041, REQ-SEC-037, 051, 048, REQ-AUTHZ-033), all through `transitionVersion` like T3:
//   rejectVersion          a steward of the target returns a pending version to its writer's private scope (status `private`, no target). No reason is
//                          accepted or stored. No fresh window is needed (REQ-SEC-048: a reject adds no exposure). A `reject` event with the steward as actor.
//   rejectDeclassification a source steward rejects one requirement; the proposal is rejected the same way, every other requirement is voided, and
//                          NOTHING is written to the version's history: the audit record `version.declassify_reject` names the source scope (never the target)
//                          and the steward, and the writer sees only the return to private (REQ-SEC-037, REQ-WRT-040, TC-LEAK-032).
//   systemRejectCascade    every pending version of another writer that has the rejected version in its effective source set goes back to private too
//                          (REQ-SEC-051), to a fixpoint, in the same transaction, with the dependants locked in ascending version ID. It is written to the audit
//                          log only (`version.system_reject`) and never to a history (REQ-WRT-041). Withdrawal, delete and erasure of later slices call it too.
// The audit records are the last statement of the transaction, through the audit interface's manual shape, as in `approve.ts`.
import type { PoolClient } from "pg";
import { createPdp, memberOfScope } from "../authz/pdp.js";
import { checkReject, checkVersion } from "../authz/pep.js";
import { rlsSettingsOf, type RequestCtx } from "../authz/context.js";
import { actions, mcpActor, pageActor, withAuditRetries, type ActionId, type AuditActor, type AuditEntry } from "../audit/index.js";
import type { Audit, AppendedHead } from "../audit/index.js";
import type { PageSession } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import type { Directory, PersonHandle } from "../directory/types.js";
import { stewardScopesOf } from "../directory/stewards.js";
import type { KeyringStore } from "../keyring/store.js";
import { record, type ReadEntry } from "./read-log.js";
import type { SealedRow } from "./store.js";
import { transitionVersion, type TransitionApplyCtx, type TransitionDeps } from "./transition.js";
import type { WrapState } from "./wrap-spec.js";

export interface RejectDeps {
  keys: KeyService;
  ring: KeyringStore;
  transition: Pick<TransitionDeps, "pool" | "bounds" | "step" | "monotonicMs" | "report">;
  directory: Directory;
  clock: Clock;
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">;
}

interface RejectTarget {
  versionId: string;
  /** The proposal reference the form carried, or the one `brain_reject` read with its access check. */
  proposalRef: string;
  orgId: string;
  privateScopeId: string;
}
/**
 * Who rejects comes from a verified context only: the page session, or the request context of `brain_reject`. The tool returns the version, so its read is
 * recorded in the same transaction (REQ-SEC-070 item 1); a page returns none.
 */
export type RejectInput = RejectTarget & ({ session: PageSession } | { caller: RequestCtx; read: ReadEntry });

export interface RejectDeclassificationInput {
  /** The request's own ID (the reference of the page). */
  requirementId: string;
  proposalRef: string;
  session: PageSession;
  privateScopeId: string;
}

/** Nothing changed. There is one page text for every reason: a reject has no window to close. */
export type RejectResult = { kind: "rejected" } | { kind: "refused"; why: "stale" };

/** A statement of `apply` changed no row: a policy of migration 0054 held it back. The transaction is rolled back and nothing changed. */
class RejectRefused extends Error {
  constructor() {
    super("the rejection was refused by the item store");
  }
}

export const privateState = (row: SealedRow): WrapState => ({ status: "private", scopeKind: "private", scopeId: row.scopeId, writerHandle: row.writerHandle, targetScopeId: null });

// ---- The cascade (REQ-SEC-051) ----------------------------------------------------------------------------------------------------------------

/** A locked row as the functions of the item store give it, without its body. */
export type LockedRow = { id: string; org_id: string; scope_id: string; scope_kind: string; status: string; writer_handle: string; target_scope_id: string | null; dek_id: string };
export const sealedRow = (r: LockedRow): SealedRow => ({
  id: r.id, orgId: r.org_id, scopeId: r.scope_id, scopeKind: r.scope_kind, status: r.status, writerHandle: r.writer_handle, targetScopeId: r.target_scope_id, dekId: r.dek_id,
  body: Buffer.alloc(0), // the wrap never reads the body
});
const REWRAP_CONCURRENCY = 8;
/** Gives each of these waiting versions, which go back in this transaction, the wrap of a private note. */
export async function rewrapReturned(ctx: TransitionApplyCtx, rows: readonly LockedRow[]): Promise<void> {
  for (let i = 0; i < rows.length; i += REWRAP_CONCURRENCY) {
    await Promise.all(rows.slice(i, i + REWRAP_CONCURRENCY).map((r) => ctx.rewrapOther(sealedRow(r), privateState(sealedRow(r)))));
  }
}

/**
 * Returns every pending version of another writer that depends on `root` to private, on the caller's transaction (`root` must have been moved to private by
 * this same transaction: the database functions answer for nothing else). The dependants are locked in ascending ID by the database, each is wrapped for
 * its writer's private scope, and the item-store change is one call. Returns the audit entries, one `version.system_reject` per dependant, to be appended
 * with the causing action's own record. Nothing is written to any history.
 */
export async function systemRejectCascade(
  tx: PoolClient,
  ctx: TransitionApplyCtx,
  input: { root: string; actionId: ActionId; cause: "source_removed" | "source_withdrawn" | "rollback"; at: Date },
): Promise<AuditEntry[]> {
  const plan = (await tx.query<LockedRow>("select id, org_id, scope_id, scope_kind, status, writer_handle, target_scope_id, dek_id from witan_system_reject_plan($1)", [input.root])).rows;
  if (plan.length === 0) return [];
  await rewrapReturned(ctx, plan);
  const moved = (await tx.query<{ n: number }>("select witan_system_reject_apply($1, $2, $3) as n", [input.root, plan.map((r) => r.id), input.at])).rows[0]?.n;
  if (moved !== plan.length) throw new RejectRefused();
  return plan.map((r) => actions.versionSystemReject({ actionId: input.actionId, returned: r.id, targetScope: r.target_scope_id as string, cause: input.cause }));
}

// ---- T4 by a steward of the target -------------------------------------------------------------------------------------------------------------

/**
 * Runs a reject again once after PostgreSQL ended it as the victim of a deadlock (40P01): two cascades, or a cascade and a proposal, locking rows in
 * different orders. A reject is incident response (REQ-SEC-051), so it is not left to the person to click again. A second deadlock is the error it is:
 * the page answers 503 and nothing changed (final review, Kai N3).
 */
export async function retryOnDeadlock<T>(attempt: () => Promise<T>): Promise<T> {
  try {
    return await attempt();
  } catch (e) {
    if ((e as { code?: string } | null)?.code !== "40P01") throw e;
    return attempt();
  }
}

export const rejectVersion = (deps: RejectDeps, input: RejectInput): Promise<RejectResult> => retryOnDeadlock(() => withAuditRetries(() => attemptReject(deps, input)));

async function attemptReject(deps: RejectDeps, input: RejectInput): Promise<RejectResult> {
  const person = "session" in input ? input.session.handle : (input.caller.person as PersonHandle);
  const actor: AuditActor = "session" in input ? pageActor(input.session) : mcpActor(input.caller);
  const floorRead = await deps.audit.beginFloor();
  let head: AppendedHead | undefined;

  const result = await transitionVersion(
    { keys: deps.keys, ring: deps.ring, ...deps.transition },
    {
      versionId: input.versionId,
      // The scopes the person stewards are readable for this transaction, as at approve: the policies of migration 0054 need the steward scopes, and the new
      // row of an update must be readable by the connection (the writer's private scope is not, so the policy reads it through a function).
      settings: await (async () => {
        const stewardScopes = await stewardScopesOf(deps.transition.pool, person, input.orgId);
        return rlsSettingsOf({ person, ownScope: input.privateScopeId, readScopes: stewardScopes, privateReadable: false, stewardScopes });
      })(),
      decide: async (tx, row) => {
        if (row.status !== "pending" || row.targetScopeId === null) return null;
        const target = (await tx.query<{ id: string; org_id: string; kind: "group" | "org" | "private" }>("select id, org_id, kind from scopes where id = $1", [row.targetScopeId])).rows[0];
        if (!target || target.org_id !== input.orgId || target.kind === "private") return null;
        const proposal = (await tx.query<{ ref: string; state: string }>("select ref, state from proposals where version_id = $1", [row.id])).rows[0];
        if (!proposal || proposal.state !== "open" || proposal.ref !== input.proposalRef) return null;
        // A steward of the target now, and a member of it (the rule the page was shown under). No window, no readiness: a reject is allowed for any open proposal.
        if (!(await stewardScopesOf(tx, person, input.orgId)).includes(target.id)) return null;
        if (!(await memberOfScope(tx, target, await deps.directory.facts(person, tx)))) return null;
        // Through an agent: both principals again, on this transaction, so an agent blocked or stripped of a grant since the tool's check rejects nothing.
        if ("caller" in input) {
          const now = { ...input.caller, pdp: createPdp({ db: tx, directory: deps.directory, orgId: input.orgId }) };
          if (!(await checkVersion(now, row)) || !(await checkReject(now, row))) return null;
        }
        return privateState(row);
      },
      apply: async (tx, row, _to, ctx) => {
        const at = deps.clock.now();
        const actionId = deps.audit.newActionId();
        // One function of the owner makes the whole return (migration 0054): the version, its proposal, its requirements and the `reject` event, for a steward of
        // the target. No UPDATE policy can: the new row is private to the writer, and PostgreSQL checks it against the SELECT policies too.
        const done = (await tx.query<{ ok: boolean }>("select witan_reject_version($1, $2) as ok", [row.id, at])).rows[0]?.ok;
        if (!done) throw new RejectRefused();
        const cascade = await systemRejectCascade(tx, ctx, { root: row.id, actionId, cause: "source_removed", at });
        if ("read" in input) await record(tx, person, [input.read]);
        // The last statement on the client (the interface refuses any other after it, but the commit).
        head = await deps.audit.append(tx, floorRead, [actions.versionReject({ actor, actionId, returned: row.id, targetScope: row.targetScopeId as string }), ...cascade]);
      },
    },
  ).catch((e: unknown) => {
    if (e instanceof RejectRefused) return { kind: "stale" as const };
    throw e;
  });
  if (result.kind === "stale") return { kind: "refused", why: "stale" };
  if (head) await deps.audit.afterCommit(head);
  return { kind: "rejected" };
}

// ---- The rejection of a declassification by a source steward ------------------------------------------------------------------------------------

export const rejectDeclassification = (deps: RejectDeps, input: RejectDeclassificationInput): Promise<RejectResult> =>
  retryOnDeadlock(() => withAuditRetries(() => attemptRejectDeclassification(deps, input)));

async function attemptRejectDeclassification(deps: RejectDeps, input: RejectDeclassificationInput): Promise<RejectResult> {
  const { session } = input;
  const person = session.handle;
  const actor: AuditActor = pageActor(session);
  const floorRead = await deps.audit.beginFloor();
  let head: AppendedHead | undefined;
  let recorded = "";

  const result = await transitionVersion(
    { keys: deps.keys, ring: deps.ring, ...deps.transition },
    {
      versionId: input.requirementId,
      // The source steward reads nothing of the version: only their own scope, and the functions of migration 0051 and 0054 answer for the requirement.
      settings: rlsSettingsOf({ person, ownScope: input.privateScopeId, readScopes: [], privateReadable: false, stewardScopes: [] }),
      lockAndLoad: async (tx) => {
        // The lock of the item version row, taken by the function that also decides whether this person may act on the requirement (migration 0051).
        const locked = (await tx.query<{ version_id: string; recorded_scope_id: string; proposal_ref: string }>("select version_id, recorded_scope_id, proposal_ref from witan_declass_lock($1)", [input.requirementId])).rows[0];
        if (!locked || locked.proposal_ref !== input.proposalRef) return null;
        const r = (await tx.query<LockedRow>("select id, org_id, scope_id, scope_kind, status, writer_handle, target_scope_id, dek_id from witan_declass_reject_row($1)", [input.requirementId])).rows[0];
        if (!r) return null;
        recorded = locked.recorded_scope_id;
        return sealedRow(r);
      },
      decide: async (_tx, row) => (row.status === "pending" && row.targetScopeId !== null ? privateState(row) : null),
      apply: async (tx, row, _to, ctx) => {
        const at = deps.clock.now();
        const actionId = deps.audit.newActionId();
        // One function of the owner makes the whole return (migration 0054): the requirement, the version, the proposal and every other requirement. No history
        // event is written: the rejection is not recorded in the version's history, and the steward is named in the audit log only (REQ-WRT-040).
        const done = (await tx.query<{ id: string | null }>("select witan_reject_declassification($1, $2) as id", [input.requirementId, at])).rows[0]?.id;
        if (done !== row.id) throw new RejectRefused();
        const cascade = await systemRejectCascade(tx, ctx, { root: row.id, actionId, cause: "source_removed", at });
        head = await deps.audit.append(tx, floorRead, [actions.versionDeclassifyReject({ actor, actionId, returned: row.id, sourceScope: recorded }), ...cascade]);
      },
    },
  ).catch((e: unknown) => {
    if (e instanceof RejectRefused) return { kind: "stale" as const };
    throw e;
  });
  if (result.kind === "stale") return { kind: "refused", why: "stale" };
  if (head) await deps.audit.afterCommit(head);
  return { kind: "rejected" };
}
