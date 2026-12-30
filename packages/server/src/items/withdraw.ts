// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// T15 (REQ-WRT-036, REQ-TOOL-121): the writer takes back their own pending version, which returns to their private scope with its ID, content and sources
// unchanged. The one implementation, for `brain_withdraw` and for taking back on a page of the server. It runs through `transitionVersion` like T3, T4 and
// T14, so a withdraw that races a confirm or a reject waits for the version's row and exactly one of them applies.
//
// Every pending version of another writer that depends on this one goes back too (REQ-SEC-051, 052), in the same transaction. The withdraw is an event in the
// version's history, which names the agent, and no audit record; each dependant is one `version.system_reject` in the audit log and nothing in a history. The audit floor is read
// and checked before every withdraw, so that an audit log that is down or damaged fails them all alike and never tells the writer that a dependant exists.
import { withAuditRetries, type AppendedHead, type Audit } from "../audit/index.js";
import type { PageSession } from "../auth/sessions.js";
import { rlsSettingsOf, type RequestCtx } from "../authz/context.js";
import { record } from "./read-log.js";
import { privateState, retryOnDeadlock, systemRejectCascade, type RejectDeps } from "./reject.js";
import { loadSealedRows } from "./store.js";
import { transitionVersion } from "./transition.js";

export type WithdrawDeps = Omit<RejectDeps, "directory" | "audit"> & { audit: RejectDeps["audit"] & Pick<Audit, "assertAppendable"> };

/**
 * Who withdraws comes from a verified context only: the request context of the tool, or a page session. The tool returns the version, so its read is recorded
 * in the same transaction (REQ-SEC-070 item 1), unless its content does not open and nothing is returned (`returned: false`). A page binds its form to the
 * proposal it showed: `proposalRef` is the reference the form carried; `readScopes` are the shared scopes the person may read now.
 */
export type WithdrawInput = { versionId: string } & ({ caller: RequestCtx; returned: boolean } | { session: PageSession; privateScopeId: string; readScopes: readonly string[]; proposalRef: string });

/**
 * `hidden`: the caller may not see the version (now), or there is none. `not_pending`: it is theirs and in another state. `changed`: it is pending, but not
 * under the proposal the form showed. Nothing changed in any of them.
 */
export type WithdrawResult = { kind: "withdrawn" } | { kind: "refused"; why: "hidden" | "not_pending" | "changed" };

/** The item store held the change back (migration 0083). The transaction is rolled back and nothing changed. */
class WithdrawRefused extends Error {
  constructor() {
    super("the withdraw was refused by the item store");
  }
}

export const withdrawVersion = (deps: WithdrawDeps, input: WithdrawInput): Promise<WithdrawResult> => retryOnDeadlock(() => withAuditRetries(() => attemptWithdraw(deps, input)));

async function attemptWithdraw(deps: WithdrawDeps, input: WithdrawInput): Promise<WithdrawResult> {
  const { versionId } = input;
  const by =
    "caller" in input
      ? { person: input.caller.person, settings: input.caller.rlsSettings, agent: input.caller.agent, channel: "mcp" }
      : {
          person: input.session.handle,
          settings: rlsSettingsOf({ person: input.session.handle, ownScope: input.privateScopeId, readScopes: [...input.readScopes], privateReadable: true }),
          agent: null,
          channel: "brain_page",
        };
  const floorRead = await deps.audit.beginFloor();
  deps.audit.assertAppendable(floorRead);
  let head: AppendedHead | undefined;
  let why: "hidden" | "not_pending" | "changed" = "hidden";

  const result = await transitionVersion(
    { keys: deps.keys, ring: deps.ring, ...deps.transition },
    {
      versionId,
      settings: by.settings,
      // The lock through the owner's function, then the row under the caller's own policies: a version that was published while this waited is seen only by a
      // caller who may read it where it is now.
      lockAndLoad: async (tx) => {
        const locked = (await tx.query<{ ok: boolean }>("select witan_withdraw_lock($1) as ok", [versionId])).rows[0]?.ok;
        return locked ? ((await loadSealedRows(tx, [versionId]))[0] ?? null) : null;
      },
      decide: async (tx, row) => {
        if (row.status !== "pending") {
          why = "not_pending";
          return null;
        }
        const proposal = (await tx.query<{ ref: string }>("select ref from proposals where version_id = $1 and state = 'open'", [versionId])).rows[0];
        if (!proposal || ("proposalRef" in input && proposal.ref !== input.proposalRef)) {
          why = "changed";
          return null;
        }
        return privateState(row);
      },
      apply: async (tx, row, _to, ctx) => {
        const at = deps.clock.now();
        const done = (await tx.query<{ ok: boolean }>("select witan_withdraw_version($1, $2, $3, $4) as ok", [versionId, at, by.channel, by.agent])).rows[0]?.ok;
        if (!done) throw new WithdrawRefused();
        const cascade = await systemRejectCascade(tx, ctx, { root: versionId, actionId: deps.audit.newActionId(), cause: "source_removed", at });
        if ("caller" in input && input.returned) await record(tx, by.person, [{ versionId, recordedScopeId: row.scopeId }]);
        // The last statement on the client (the interface refuses any other after it, but the commit).
        if (cascade.length > 0) head = await deps.audit.append(tx, floorRead, cascade);
      },
    },
  );
  if (result.kind === "stale") return { kind: "refused", why };
  if (head) await deps.audit.afterCommit(head);
  return { kind: "withdrawn" };
}
