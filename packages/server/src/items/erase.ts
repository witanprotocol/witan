// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// T7 (REQ-ERA-001 to 003, 010, 011, REQ-TOOL-901, REQ-CRYPT-054): a version is erased for good, with the earlier private drafts that it replaced. Three steps, each
// of which can run again:
//   1. one item-store transaction: each row becomes a tombstone without content, and every row that is a part of the version goes, its search row too; a copy of its
//      source snapshot stays apart for a day, for the checks of what its readers write next (REQ-SEC-070 item 7); when it was waiting, the waiting versions of
//      others that were built on it go back to their writers (REQ-SEC-051); the action is marked in progress, and its audit records are the last statement
//      (REQ-AUD-020);
//   2. the keyring destroys each data key, every wrap of it, with an entry in the erasure log;
//   3. the tombstone forgets the data key ID, and the action is complete when none is left.
// Who may erase what is decided by the database on the locked rows (migration 0088), so an approval that wins the race leaves a published version, which this never
// touches. Nothing here opens a version: a damaged one can be erased as well.
//
// Which data key belongs to a version is never taken from the tombstone alone, which somebody with the item store can change: the version and its scope come from
// audit records whose MAC is right, and the keyring checks the key against them (keyring migration 0013). When that fails no key is destroyed, an admin is told,
// and the action stays in progress and is tried again at every resume: the server cannot know which key is the right one (REQ-AUD-020 item 5).
import type { Pool } from "pg";
import { actions, advance, markInProgress, mcpActor, versionsDeletedBy, withAuditRetries, type AppendedHead, type Resumer } from "../audit/index.js";
import type { RequestCtx } from "../authz/context.js";
import { createPdp } from "../authz/pdp.js";
import { checkDelete, checkVersion } from "../authz/pep.js";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import type { KeyringStore } from "../keyring/store.js";
import { retryOnDeadlock, systemRejectCascade, type RejectDeps } from "./reject.js";
import type { IntegrityReason } from "./sealing.js";
import type { SealedRow } from "./store.js";
import { transitionVersion } from "./transition.js";

export type EraseDeps = RejectDeps & { log?: (m: string) => void };

/**
 * `drafts`: how many earlier drafts went with it. `sharedRemains`: the walk back stopped at a shared version that both principals may read now. `hidden`: not a
 * version the caller may erase (now), or there is none, and nothing changed.
 */
export type EraseResult = { kind: "erased"; drafts: number; sharedRemains: boolean } | { kind: "hidden" };

/** The item store held the change back. The transaction is rolled back and nothing changed. */
class EraseRefused extends Error {
  constructor() {
    super("the erase was refused by the item store");
  }
}

/** Throws when a key could not be destroyed at once: the versions are gone for everybody, and the resumer finishes. The caller must not say "erased" then. */
export async function eraseVersion(deps: EraseDeps, input: EraseInput): Promise<EraseResult> {
  const committed = await retryOnDeadlock(() => withAuditRetries(() => eraseInItemStore(deps, input)));
  if (!committed) return { kind: "hidden" };
  await deps.audit.afterCommit(committed.head);
  const { report, pool } = deps.transition;
  await finishErase({ ...deps, pool, ...(report ? { report } : {}) }, committed.actionId);
  return { kind: "erased", drafts: committed.drafts, sharedRemains: committed.sharedRemains };
}

interface EraseInput {
  versionId: string;
  caller: RequestCtx;
}

async function eraseInItemStore(deps: EraseDeps, { versionId, caller }: EraseInput): Promise<{ actionId: string; head: AppendedHead; drafts: number; sharedRemains: boolean } | null> {
  const floorRead = await deps.audit.beginFloor();
  const actionId = deps.audit.newActionId();
  let head: AppendedHead | undefined;
  /** The version named and then its earlier drafts, as they were when they were locked. */
  let rows: SealedRow[] = [];
  let stoppedAt: string | null = null;
  let sharedRemains = false;
  const result = await transitionVersion(
    { keys: deps.keys, ring: deps.ring, ...deps.transition },
    {
      versionId,
      rewrap: false,
      settings: caller.rlsSettings,
      lockAndLoad: async (tx) => {
        const locked = (
          await tx.query<{ id: string; org_id: string; scope_id: string; scope_kind: string; status: string; writer_handle: string; target_scope_id: string | null; dek_id: string; predecessor: string | null }>(
            "select * from witan_erase_lock($1)",
            [versionId],
          )
        ).rows;
        stoppedAt = locked.at(-1)?.predecessor ?? null;
        rows = locked.map((r) => ({
          id: r.id, orgId: r.org_id, scopeId: r.scope_id, scopeKind: r.scope_kind, status: r.status, writerHandle: r.writer_handle, targetScopeId: r.target_scope_id, dekId: r.dek_id, body: Buffer.alloc(0),
        }));
        return rows[0] ?? null;
      },
      decide: async (tx, row) => {
        // Both principals again, on this transaction, so an agent blocked or stripped of a grant since the tool's check erases nothing.
        const now = { ...caller, pdp: createPdp({ db: tx, directory: deps.directory, orgId: caller.org }) };
        if (!(await checkVersion(now, row)) || !(await checkDelete(now, row))) return null;
        if (stoppedAt !== null) {
          // As the caller's row-level security shows it: no row for one they may not read.
          const s = (
            await tx.query<{ id: string; scope_id: string; status: string; writer_handle: string }>(
              "select id, scope_id, status, writer_handle from item_versions where id = $1 and scope_kind <> 'private' and status in ('published', 'superseded')",
              [stoppedAt],
            )
          ).rows[0];
          sharedRemains = s !== undefined && (await checkVersion(now, { id: s.id, scopeId: s.scope_id, status: s.status, writerHandle: s.writer_handle, targetScopeId: null })) !== null;
        }
        return { ...row, status: "erased", targetScopeId: null };
      },
      apply: async (tx, _row, _to, ctx) => {
        const at = deps.clock.now();
        const done = (await tx.query<{ n: number }>("select witan_erase_version($1, $2, $3, 'mcp', $4) as n", [versionId, at, actionId, caller.agent])).rows[0]?.n;
        if (done !== rows.length) throw new EraseRefused();
        const cascade = [];
        // Only from one that was waiting: what others built on a private note went back when it stopped waiting, and what they proposed since is theirs (REQ-ERA-011).
        for (const r of rows) if (r.status === "pending") cascade.push(...(await systemRejectCascade(tx, ctx, { root: r.id, actionId, cause: "source_removed", at })));
        await markInProgress({ client: tx }, tx, { actionId, kind: "version.delete" });
        // The last statement on the client (the interface refuses any other after it, but the commit).
        head = await deps.audit.append(tx, floorRead, [...rows.map((r) => actions.versionDelete({ actor: mcpActor(caller), actionId, deleted: r.id, scope: r.scopeId })), ...cascade]);
      },
    },
  );
  return result.kind === "done" && head ? { actionId, head, drafts: rows.length - 1, sharedRemains } : null;
}

export interface FinishDeps {
  pool: Pick<Pool, "query">;
  ring: Pick<KeyringStore, "eraseDataKey">;
  keys: Pick<KeyService, "currentOrgId" | "auditMacKey">;
  clock: Clock;
  /** Tells the admin of a data key that is not shown to belong to its version: an integrity alert with the data key ID (REQ-CRYPT-054). */
  report?: (reason: IntegrityReason, keyId: string) => Promise<void>;
  /** Gets the action ID and which check failed. */
  log?: (m: string) => void;
}

/** Steps 2 and 3 for every version of the action that still names its data key. A stop between them destroys the key again next time, which changes nothing. */
export async function finishErase(deps: FinishDeps, actionId: string): Promise<void> {
  const refuse = async (why: string, dekIds: readonly string[]): Promise<never> => {
    for (const dekId of dekIds) await deps.report?.("row_mismatch", dekId);
    deps.log?.(`action ${actionId} (version.delete): ${why}`);
    throw new Error(why);
  };
  const recorded = await versionsDeletedBy(deps.pool, deps.keys, actionId);
  const left = (await deps.pool.query<{ id: string; dek_id: string }>("select id, dek_id from witan_erase_unfinished($1)", [actionId])).rows;
  const unnamed = left.filter((v) => !recorded.has(v.id));
  // Checked for all of them before the first key goes.
  if (recorded.size === 0 || unnamed.length > 0) return refuse("the audit log does not name the version", unnamed.length > 0 ? unnamed.map((v) => v.dek_id) : [""]);
  const refused: string[] = [];
  for (const v of left) {
    const done = await deps.ring.eraseDataKey({ versionId: v.id, dekId: v.dek_id, scopeId: recorded.get(v.id) as string, at: deps.clock.now(), actionId });
    if (done) await deps.pool.query("select witan_erase_key_gone($1, $2)", [actionId, v.id]);
    else refused.push(v.dek_id);
  }
  if (refused.length > 0) return refuse("the data key is not the version's", refused);
  await advance(deps.pool, actionId, 1, "complete");
}

/** Finishes an erase that stopped after its first step, with the same checks. */
export const eraseResumer =
  (deps: FinishDeps): Resumer =>
  ({ actionId }) =>
    finishErase(deps, actionId);
