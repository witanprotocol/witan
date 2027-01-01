// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// T3: a steward publishes a pending version (REQ-WRT-013, 020 to 024, REQ-SEC-029, 030, REQ-ITEM-022). It runs through `transitionVersion`, so the access
// re-check, the "still pending" compare, the new wrap and the commit happen on one transaction of the transition pool with the version row locked
// (REQ-CRYPT-032). Everything REQ-SEC-030 lists is read again inside that transaction from live facts; nothing the page held is trusted:
//   the session's freshness window (Kai PN1: the session row is read again, not the object the route loaded), the proposal reference, the confirmer's
//   steward role and membership of the target, the readiness of the proposal (declassifications, pending sources of another writer), the writer's
//   account and membership of the target from the same directory facts, and the agent the version was written through.
// The audit record `version.approve` carries `self` when the confirmer is the writer of the version (REQ-WRT-014 item 2). It is the last statement of the
// same transaction (REQ-AUD-070), through the audit interface's manual shape: the floor
// is read before the transaction, the record is appended last, the commit is the transition's own, and the floor is raised after it.
//
// A correction of a version in the target scope is published only while that version is the current one, and replaces it in the same transaction (T5,
// REQ-WRT-031): the version is locked after the correction, so of two corrections confirmed at once the later one finds it replaced and stays pending. A
// correction of a private draft replaces nothing here: the draft was replaced when the correction was written (T6).
import type { PoolClient } from "pg";
import { memberOfScope } from "../authz/pdp.js";
import { rlsSettingsOf } from "../authz/context.js";
import { actions, pageActor, withAuditRetries, type AuditActor } from "../audit/index.js";
import type { Audit, AppendedHead } from "../audit/index.js";
import { FRESH_WINDOW_MS, SESSION_LIFETIME_MS, type PageSession } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import type { Directory, PersonHandle } from "../directory/types.js";
import { stewardScopesOf } from "../directory/stewards.js";
import type { KeyringStore } from "../keyring/store.js";
import { retryOnDeadlock } from "./reject.js";
import { insertEvents } from "./store.js";
import { transitionVersion, type TransitionDeps } from "./transition.js";

export interface ApproveDeps {
  keys: KeyService;
  ring: KeyringStore;
  transition: Pick<TransitionDeps, "pool" | "bounds" | "step" | "monotonicMs" | "report">;
  directory: Directory;
  clock: Clock;
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit">;
}

export interface ApproveInput {
  versionId: string;
  /** The proposal reference the confirm form carried. */
  proposalRef: string;
  /** The signed-in page session of the confirmer, as the route loaded it (the window is read again inside the transaction). */
  session: PageSession;
  orgId: string;
  privateScopeId: string;
}

export type ApproveResult =
  /** `replaced`: it was a correction, and the version it corrects was replaced with it. */
  | { kind: "published"; replaced: boolean }
  /**
   * Nothing changed. `why` is for the route: a closed window goes to step-up, and `replaced_before` is a correction of a version of the target scope that is
   * replaced already, which the page says too. The page text is the same for every other reason.
   */
  | { kind: "refused"; why: "not_fresh" | "stale" | "replaced_before" };

export const approveVersion = (deps: ApproveDeps, input: ApproveInput): Promise<ApproveResult> => retryOnDeadlock(() => withAuditRetries(() => attemptApprove(deps, input)));

async function attemptApprove(deps: ApproveDeps, input: ApproveInput): Promise<ApproveResult> {
  const { session } = input;
  const person = session.handle;
  const actor: AuditActor = pageActor(session);
  // Read before the transaction takes any snapshot of its own (the interface's rule); `AuditUnavailable` here means the action failed with no effect.
  const floorRead = await deps.audit.beginFloor();
  const why: { value: "not_fresh" | "stale" | "replaced_before" } = { value: "stale" };
  let head: AppendedHead | undefined;
  /** The version in the target scope that this one replaces. */
  let replaces: string | undefined;

  const result = await transitionVersion(
    { keys: deps.keys, ring: deps.ring, ...deps.transition },
    {
      versionId: input.versionId,
      // The settings of the row-level security policies of migration 0050; the steward role is read again below, live, before anything is decided.
      // The new row of an update must also be one the connection may read (the select policy applies to it), so the scopes the person stewards are readable
      // for this transaction; that is the target only, and only code of this file runs on it, after the membership check of `decide`.
      settings: await (async () => {
        const stewardScopes = await stewardScopesOf(deps.transition.pool, person, input.orgId);
        return rlsSettingsOf({ person, ownScope: input.privateScopeId, readScopes: stewardScopes, privateReadable: false, stewardScopes });
      })(),
      decide: async (tx, row) => {
        const now = deps.clock.now();
        // 1. The window: the session row itself, inside the lock (Kai PN1). A revoked or expired session has no window.
        if (!(await windowOpen(tx, session.id, now))) {
          why.value = "not_fresh";
          return null;
        }
        if (row.status !== "pending" || row.targetScopeId === null) return null;
        const target = (await tx.query<{ id: string; org_id: string; kind: "group" | "org" | "private" }>("select id, org_id, kind from scopes where id = $1", [row.targetScopeId])).rows[0];
        if (!target || target.org_id !== input.orgId || target.kind === "private") return null;
        // 2. The same proposal: the reference of the form is the reference of the row, and the proposal is open.
        const proposal = (await tx.query<{ ref: string; state: string }>("select ref, state from proposals where version_id = $1", [row.id])).rows[0];
        if (!proposal || proposal.state !== "open" || proposal.ref !== input.proposalRef) return null;
        // 3. The confirmer is a steward of the target now, and a member of it (the same rule the page was shown under).
        if (!(await stewardScopesOf(tx, person, input.orgId)).includes(target.id)) return null;
        if (!(await memberOfScope(tx, target, await deps.directory.facts(person, tx)))) return null;
        // 4. Ready now: every requirement confirmed, none required or rejected, no pending source of another writer (one definition, migration 0041).
        const ready = (await tx.query<{ ready: boolean }>("select witan_proposal_ready($1, $2) as ready", [row.id, target.id])).rows[0];
        if (ready?.ready !== true) return null;
        // 5. The writer: an enabled account and a member of the target, from the same directory facts.
        if (!(await writerMayPublish(tx, deps.directory, target, row.writerHandle))) return null;
        // 6. The agent the version was written through is not blocked.
        const meta = (await tx.query<{ agent_client_id: string | null; supersedes: string | null }>("select agent_client_id, supersedes from item_versions where id = $1", [row.id])).rows[0];
        if (!meta) return null;
        if (meta.agent_client_id !== null) {
          const agent = (await tx.query<{ status: string }>("select status from agents where client_id = $1", [meta.agent_client_id])).rows[0];
          if (agent?.status === "blocked") return null;
        }
        // 7. A correction of a shared version: that version is locked, and is still the current one of the target. Last, so the lock is held only by a confirm that
        // passes everything else.
        if (meta.supersedes !== null) {
          const pred = (await tx.query<{ id: string; scope_id: string; scope_kind: string; status: string }>("select * from witan_lock_predecessor($1)", [row.id])).rows[0];
          if (!pred) return null;
          if (pred.scope_kind !== "private") {
            if (pred.scope_id !== target.id) return null;
            if (pred.status !== "published") {
              if (pred.status === "superseded") why.value = "replaced_before";
              return null;
            }
            replaces = pred.id;
          }
        }
        return { status: "published", scopeKind: target.kind, scopeId: target.id, writerHandle: row.writerHandle, targetScopeId: null };
      },
      apply: async (tx, row, to) => {
        const at = deps.clock.now();
        // The version first, while its proposal is still open and ready (its policy needs both); then the proposal, whose policy needs the published version.
        const moved = await tx.query(
          `update item_versions
              set status = 'published', scope_id = $2, scope_kind = $3, target_scope_id = null, target_scope_kind = null,
                  trust_level = 'reviewed', version_number = witan_next_version(id, $2), approver_handle = $4, approved_at = $5
            where id = $1 and status = 'pending'`,
          [row.id, to.scopeId, to.scopeKind, person, at],
        );
        if (moved.rowCount !== 1) throw new ApproveRefused();
        if (replaces !== undefined) {
          const done = (await tx.query<{ ok: boolean }>("select witan_supersede_published($1, $2) as ok", [row.id, at])).rows[0]?.ok;
          if (!done) throw new ApproveRefused();
        }
        const closed = await tx.query("update proposals set state = 'approved', decided_at = $2, decided_by = $3 where version_id = $1 and state = 'open'", [row.id, at, person]);
        if (closed.rowCount !== 1) throw new ApproveRefused();
        await insertEvents(tx, row.id, ["approve"], person, at);
        // The last statement on the client (the interface refuses any other after it, but the commit).
        head = await deps.audit.append(tx, floorRead, actions.versionApprove({ actor, published: row.id, ...(replaces !== undefined ? { superseded: replaces } : {}), targetScope: to.scopeId, self: row.writerHandle === person }));
      },
    },
  ).catch((e: unknown) => {
    if (e instanceof ApproveRefused) return { kind: "stale" as const };
    throw e;
  });
  if (result.kind === "stale") return { kind: "refused", why: why.value };
  if (head) await deps.audit.afterCommit(head);
  return { kind: "published", replaced: replaces !== undefined };
}

/** A statement of `apply` changed no row: a policy of migration 0050 held it back. The transaction is rolled back and the version stays pending. */
class ApproveRefused extends Error {
  constructor() {
    super("the approval was refused by the item store");
  }
}

/** The writer check of REQ-SEC-030: an enabled account that is a member of the target, from the same directory facts. The page asks it too. */
export const writerMayPublish = async (db: Pick<PoolClient, "query">, directory: Directory, target: { id: string; kind: "group" | "org" | "private" }, writer: string): Promise<boolean> =>
  memberOfScope(db, target, await directory.facts(writer as PersonHandle, db));

/** Whether this session is live and its window is open now: read from the row, in the locked transaction. */
export async function windowOpen(tx: Pick<PoolClient, "query">, sessionId: string, now: Date): Promise<boolean> {
  const { rows } = await tx.query<{ second_factor_at: Date | null }>(
    `select second_factor_at from page_sessions
      where id = $1 and revoked_at is null and session_kind = 'full' and created_at > $2 and (expires_at is null or expires_at > $3)`,
    [sessionId, new Date(now.getTime() - SESSION_LIFETIME_MS), now],
  );
  const at = rows[0]?.second_factor_at;
  if (!at) return false;
  const age = now.getTime() - at.getTime();
  return age >= 0 && age <= FRESH_WINDOW_MS;
}
