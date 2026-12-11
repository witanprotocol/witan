// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A source steward confirms one declassification requirement (REQ-SEC-037, REQ-SEC-030, REQ-SEC-029, REQ-SEC-048, REQ-AUD-070). One transaction on the
// transition pool: the version row of the proposal is locked first (`witan_declass_lock`, the order of the transition code), which answers only if the
// person may confirm now, from live facts: the steward role, the membership of every other recorded scope, the open proposal, no pending source of another
// writer. Then the session's window is read again from its row, the proposal reference of the form is compared to the row's, the requirement moves from
// `required` to `confirmed` (zero rows is "no longer available"), and the audit record `version.declassify` is the last statement of the same transaction.
// Nothing of a version changes and no key is touched: the wrap of a pending version stays as it is. The proposal reaches the stewards of the target only
// when every requirement is confirmed, and `witan_proposal_ready` says so on its own, with no mention of the declassification (REQ-SEC-037).
import { rlsSettingsOf } from "../authz/context.js";
import { actions, pageActor, withAuditRetries, type AuditActor } from "../audit/index.js";
import type { Audit, AppendedHead } from "../audit/index.js";
import type { PageSession } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import { windowOpen } from "./approve.js";
import { isOwnProposal } from "./declass.js";
import type { TransitionDeps } from "./transition.js";

export interface DeclassifyDeps {
  transition: Pick<TransitionDeps, "pool">;
  clock: Clock;
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit">;
}

export interface DeclassifyInput {
  /** The request's own ID (the reference of the page). */
  requirementId: string;
  /** The proposal reference the confirm form carried. */
  proposalRef: string;
  session: PageSession;
  privateScopeId: string;
}

/** `not_fresh` is for the route (a closed window goes to step-up); every other refusal is `stale` and has one page text. Nothing changed in either case. */
export type DeclassifyResult = { kind: "confirmed" } | { kind: "refused"; why: "not_fresh" | "stale" };

export const confirmDeclassification = (deps: DeclassifyDeps, input: DeclassifyInput): Promise<DeclassifyResult> => withAuditRetries(() => attempt(deps, input));

async function attempt(deps: DeclassifyDeps, input: DeclassifyInput): Promise<DeclassifyResult> {
  const { session } = input;
  const person = session.handle;
  const actor: AuditActor = pageActor(session);
  // Read before the transaction takes any snapshot of its own; `AuditUnavailable` here means the action failed with no effect.
  const floorRead = await deps.audit.beginFloor();
  const client = await deps.transition.pool.connect();
  let head: AppendedHead | undefined;
  let commitSent = false;
  let refused: DeclassifyResult | undefined;
  try {
    await client.query("begin");
    for (const [name, value] of Object.entries(rlsSettingsOf({ person, ownScope: input.privateScopeId, readScopes: [], privateReadable: false, stewardScopes: [] }))) {
      await client.query("select set_config($1, $2, true)", [name, value]);
    }
    const locked = (
      await client.query<{ version_id: string; recorded_scope_id: string; proposal_ref: string }>("select version_id, recorded_scope_id, proposal_ref from witan_declass_lock($1)", [input.requirementId])
    ).rows[0];
    // The window: the session row itself, inside the lock (Kai PN1).
    if (!locked || locked.proposal_ref !== input.proposalRef) refused = { kind: "refused", why: "stale" };
    else if (!(await windowOpen(client, session.id, deps.clock.now()))) refused = { kind: "refused", why: "not_fresh" };
    if (!locked || refused) {
      await client.query("rollback");
      client.release();
      return refused ?? { kind: "refused", why: "stale" };
    }
    const moved = await client.query(
      "update declassifications set state = 'confirmed', confirmed_by = $2, confirmed_at = $3 where id = $1 and state = 'required' and proposal_version_id = $4",
      [input.requirementId, person, deps.clock.now(), locked.version_id],
    );
    if (moved.rowCount !== 1) {
      await client.query("rollback");
      client.release();
      return { kind: "refused", why: "stale" };
    }
    // The last statement on the client (the interface refuses any other after it, but the commit).
    head = await deps.audit.append(client, floorRead, actions.versionDeclassify({ actor, pending: locked.version_id, sourceScope: locked.recorded_scope_id, self: await isOwnProposal(client, locked.version_id, locked.recorded_scope_id) }));
    commitSent = true;
    await client.query("commit");
  } catch (e) {
    // After COMMIT was sent with no answer the outcome is unknown and the connection is not trusted again.
    if (!commitSent) await client.query("rollback").catch(() => undefined);
    client.release(commitSent ? true : undefined);
    throw e;
  }
  client.release();
  if (head) await deps.audit.afterCommit(head);
  return { kind: "confirmed" };
}
