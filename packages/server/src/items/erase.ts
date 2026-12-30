// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// T7 (REQ-ERA-001 to 003, 010, 011, REQ-CRYPT-054): a version is erased for good. Three steps, each of which can run again:
//   1. one item-store transaction: the row becomes a tombstone without content, and every row that is a part of the version goes, its search row too; the people
//      who read it keep what they learnt from it in the read log (REQ-SEC-070 item 7); the waiting versions of others that were built on it go back to their
//      writers (REQ-SEC-051); the action is marked in progress, and its audit records are the last statement (REQ-AUD-020);
//   2. the keyring destroys the data key, every wrap of it, with an entry in the erasure log;
//   3. the tombstone forgets the data key ID, and the action is complete.
// Who may erase is decided by the database on the locked row (migration 0087), so an approval that wins the race leaves a published version, which this never
// touches. Nothing here opens the version: a damaged one can be erased as well.
import type { Pool } from "pg";
import { actions, advance, markInProgress, mcpActor, versionsDeletedBy, withAuditRetries, type AppendedHead, type Resumer } from "../audit/index.js";
import type { RequestCtx } from "../authz/context.js";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import type { KeyringStore } from "../keyring/store.js";
import { retryOnDeadlock, systemRejectCascade, type RejectDeps } from "./reject.js";
import { transitionVersion } from "./transition.js";

export type EraseDeps = Omit<RejectDeps, "directory">;

/** `hidden`: not a version the caller may erase (now), or there is none. Nothing changed. */
export type EraseResult = { kind: "erased" } | { kind: "hidden" };

/** The item store held the change back. The transaction is rolled back and nothing changed. */
class EraseRefused extends Error {
  constructor() {
    super("the erase was refused by the item store");
  }
}

/** Throws when the key could not be destroyed at once: the version is gone for everybody, and the resumer finishes. The caller must not say "erased" then. */
export async function eraseVersion(deps: EraseDeps, input: { versionId: string; caller: RequestCtx }): Promise<EraseResult> {
  const committed = await retryOnDeadlock(() => withAuditRetries(() => eraseInItemStore(deps, input)));
  if (!committed) return { kind: "hidden" };
  await deps.audit.afterCommit(committed.head);
  await finishErase({ ...deps, pool: deps.transition.pool }, committed.actionId);
  return { kind: "erased" };
}

async function eraseInItemStore(deps: EraseDeps, { versionId, caller }: { versionId: string; caller: RequestCtx }): Promise<{ actionId: string; head: AppendedHead } | null> {
  const floorRead = await deps.audit.beginFloor();
  const actionId = deps.audit.newActionId();
  let head: AppendedHead | undefined;
  const result = await transitionVersion(
    { keys: deps.keys, ring: deps.ring, ...deps.transition },
    {
      versionId,
      rewrap: false,
      settings: caller.rlsSettings,
      lockAndLoad: async (tx) => {
        const r = (
          await tx.query<{ id: string; org_id: string; scope_id: string; scope_kind: string; status: string; writer_handle: string; target_scope_id: string | null; dek_id: string }>(
            "select * from witan_erase_lock($1)",
            [versionId],
          )
        ).rows[0];
        return r
          ? { id: r.id, orgId: r.org_id, scopeId: r.scope_id, scopeKind: r.scope_kind, status: r.status, writerHandle: r.writer_handle, targetScopeId: r.target_scope_id, dekId: r.dek_id, body: Buffer.alloc(0) }
          : null;
      },
      decide: async (_tx, row) => ({ ...row, status: "erased", targetScopeId: null }),
      apply: async (tx, row, _to, ctx) => {
        const at = deps.clock.now();
        const done = (await tx.query<{ ok: boolean }>("select witan_erase_version($1, $2, $3, 'mcp', $4) as ok", [versionId, at, actionId, caller.agent])).rows[0]?.ok;
        if (!done) throw new EraseRefused();
        const cascade = await systemRejectCascade(tx, ctx, { root: versionId, actionId, cause: "source_removed", at });
        await markInProgress({ client: tx }, tx, { actionId, kind: "version.delete" });
        // The last statement on the client (the interface refuses any other after it, but the commit).
        head = await deps.audit.append(tx, floorRead, [actions.versionDelete({ actor: mcpActor(caller), actionId, deleted: versionId, scope: row.scopeId }), ...cascade]);
      },
    },
  );
  return result.kind === "done" && head ? { actionId, head } : null;
}

export interface FinishDeps {
  pool: Pick<Pool, "query">;
  ring: Pick<KeyringStore, "eraseDataKey">;
  clock: Clock;
}

const unfinished = async (pool: FinishDeps["pool"], actionId: string): Promise<Array<{ id: string; dek_id: string }>> =>
  (await pool.query<{ id: string; dek_id: string }>("select id, dek_id from witan_erase_unfinished($1)", [actionId])).rows;

/** Steps 2 and 3 for every version of the action that still names its data key. A stop between them destroys the key again next time, which changes nothing. */
async function finishErase(deps: FinishDeps, actionId: string): Promise<void> {
  for (const v of await unfinished(deps.pool, actionId)) {
    await deps.ring.eraseDataKey({ versionId: v.id, dekId: v.dek_id, at: deps.clock.now(), actionId });
    await deps.pool.query("select witan_erase_key_gone($1, $2)", [actionId, v.id]);
  }
  await advance(deps.pool, actionId, 1, "complete");
}

/** Finishes an erase that stopped after its first step. Only for versions that the audit log says this action deleted: otherwise it destroys nothing and throws. */
export const eraseResumer =
  (deps: FinishDeps & { keys: Pick<KeyService, "currentOrgId" | "auditMacKey"> }): Resumer =>
  async ({ actionId }) => {
    const recorded = await versionsDeletedBy(deps.pool, deps.keys, actionId);
    if (recorded.size === 0 || (await unfinished(deps.pool, actionId)).some((v) => !recorded.has(v.id))) throw new Error("the audit log does not name the version");
    await finishErase(deps, actionId);
  };
