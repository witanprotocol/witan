// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// T8 (REQ-TOOL-902, REQ-SEC-038, 040, 051, REQ-ERA-011): a steward confirmed the delete of a shared version. One item-store transaction holds all of it: the version
// becomes a tombstone, the shared versions that were built on it are hidden to the end of the chain, the waiting ones go back to their writers, the link is used up
// and the audit records are written. So nothing is ever half done; only the data key is left for the steps that `erase.ts` describes, which a resumer finishes.
//
// The database decides on the locked rows what is built on what (migration 0091), and nobody passes it a list to choose from. What the page showed is checked here:
// the steward agreed to a number of notes, and the delete stops when the notes that they may read are other ones now.
import { createHash } from "node:crypto";
import type { PoolClient } from "pg";
import { actions, markInProgress, pageActor, withAuditRetries, type ActionId, type AppendedHead, type AuditEntry } from "../audit/index.js";
import type { PageSession } from "../auth/sessions.js";
import { failureClass, rlsSettingsOf } from "../authz/context.js";
import { memberOfScope } from "../authz/pdp.js";
import { stewardScopesOf } from "../directory/stewards.js";
import { windowOpen } from "./approve.js";
import { finishErase, type EraseDeps } from "./erase.js";
import { privateState, retryOnDeadlock } from "./reject.js";
import type { SealedRow } from "./store.js";
import { transitionVersion, type TransitionApplyCtx } from "./transition.js";

type Db = Pick<PoolClient, "query">;

/** How long a delete link works (REQ-WRT-027), and how the pages and the tool say it. */
export const DELETE_LINK_LIFE = { ms: 60 * 60 * 1000, words: "1 hour" } as const;
/** What the server keeps of a link: its reference has 130 random bits, so a plain hash is enough. */
export const deleteLinkHash = (ref: string): Buffer => createHash("sha256").update(ref).digest();

/** What a delete does to other notes, as far as this steward may read them (REQ-SEC-040). */
export interface Affected {
  /** How many shared versions it hides, and whether one of them is the version of this note that members see now. */
  hidden: number;
  hidesCurrent: boolean;
  /** How many waiting versions go back to their writers. */
  returned: number;
  /** Names the hidden ones. The form carries it, and the confirm fails when it is another one by then. Waiting versions are left out: they come and go. */
  digest: string;
}

/** Asked on the page's connection, and again on the locked rows of the confirm: the settings of the transaction say who asks. */
export async function affectedBy(db: Db, versionId: string): Promise<Affected> {
  const { rows } = await db.query<{ id: string; waiting: boolean; shown_now: boolean }>("select id, waiting, shown_now from witan_delete_affects($1)", [versionId]);
  const hidden = rows.filter((r) => !r.waiting);
  return {
    hidden: hidden.length,
    hidesCurrent: hidden.some((r) => r.shown_now),
    returned: rows.length - hidden.length,
    digest: createHash("sha256").update(JSON.stringify([versionId, ...hidden.map((r) => [r.id, r.shown_now])])).digest("hex"),
  };
}

export interface EraseSharedInput {
  versionId: string;
  /** The hash of the link's reference. */
  link: Buffer;
  /** The digest of the page the person confirmed on. */
  seen: string;
  session: PageSession;
  orgId: string;
  privateScopeId: string;
  /** The group and org scopes the person may read, as the page's own context found them. */
  readScopes: readonly string[];
}

/**
 * `finished` is false when the note is gone and its data key is not destroyed yet. `link`: the link does not work (any more), for whatever reason. After `changed`
 * and `not_fresh` it still does. Nothing changed unless it is `erased`.
 */
export type EraseSharedResult = { kind: "erased"; finished: boolean } | { kind: "refused"; why: "link" | "not_fresh" | "changed" };

class Refused extends Error {
  constructor(readonly why: "link" | "changed") {
    super("the delete of a shared version was refused");
  }
}

export async function eraseSharedVersion(deps: EraseDeps, input: EraseSharedInput): Promise<EraseSharedResult> {
  const done = await retryOnDeadlock(() => withAuditRetries(() => eraseAndWithhold(deps, input)));
  if ("refused" in done) return { kind: "refused", why: done.refused };
  try {
    await deps.audit.afterCommit(done.head);
    const { report, pool } = deps.transition;
    await finishErase({ ...deps, pool, ...(report ? { report } : {}) }, done.actionId);
    return { kind: "erased", finished: true };
  } catch (e) {
    // The note is gone for everybody. The resumer destroys the key.
    deps.log?.(`delete of a shared note: the last step is still to be done: ${failureClass(e)}`);
    return { kind: "erased", finished: false };
  }
}

type Attempt = { refused: "link" | "not_fresh" | "changed" } | { actionId: ActionId; head: AppendedHead };

async function eraseAndWithhold(deps: EraseDeps, input: EraseSharedInput): Promise<Attempt> {
  const { session, versionId, link } = input;
  const person = session.handle;
  const floorRead = await deps.audit.beginFloor();
  const actionId = deps.audit.newActionId();
  let head: AppendedHead | undefined;
  let refused: "link" | "not_fresh" = "link";
  let askedThrough = "";
  const size: CascadeSize = { hide: 0, sendBack: 0 };
  try {
    const result = await transitionVersion(
      { keys: deps.keys, ring: deps.ring, ...deps.transition },
      {
        versionId,
        rewrap: false,
        settings: rlsSettingsOf({ person, ownScope: input.privateScopeId, readScopes: [...input.readScopes], privateReadable: false, stewardScopes: await stewardScopesOf(deps.transition.pool, person, input.orgId) }),
        lockAndLoad: async (tx) => {
          const r = (await tx.query<LockedRow & { asked_through: string }>("select * from witan_shared_erase_lock($1, $2, $3)", [versionId, link, deps.clock.now()])).rows[0];
          if (!r) return null;
          askedThrough = r.asked_through;
          return sealedRow(r);
        },
        decide: async (tx, row) => {
          if (row.orgId !== input.orgId || row.scopeKind === "private") return null;
          // The steward and the member of this moment, and the agent that asked. The writer and the agent the note was written through are not asked about: a bad note
          // of a blocked agent, or of somebody who left, must be deletable (REQ-TOOL-902).
          if (!(await stewardScopesOf(tx, person, input.orgId)).includes(row.scopeId)) return null;
          if (!(await memberOfScope(tx, { id: row.scopeId, kind: row.scopeKind as "group" | "org" }, await deps.directory.facts(person, tx)))) return null;
          if (!(await agentMayAsk(tx, askedThrough))) return null;
          if (!(await windowOpen(tx, session.id, deps.clock.now()))) {
            refused = "not_fresh";
            return null;
          }
          return { ...row, status: "erased", targetScopeId: null };
        },
        apply: async (tx, row, _to, ctx) => {
          const at = deps.clock.now();
          const done = (await tx.query<{ ok: boolean }>("select witan_erase_shared($1, $2, $3, $4, 'approval_page') as ok", [versionId, link, at, actionId])).rows[0]?.ok;
          if (!done) throw new Refused("link");
          const cascade = await withholdCascade(tx, ctx, { root: versionId, actionId, at, seen: input.seen, size });
          await markInProgress({ client: tx }, tx, { actionId, kind: "version.delete" });
          // The last statement on the client (the interface refuses any other after it, but the commit).
          head = await deps.audit.append(tx, floorRead, [actions.versionDelete({ actor: pageActor(session), actionId, deleted: versionId, scope: row.scopeId }), ...cascade]);
        },
      },
    );
    return result.kind === "done" && head ? { actionId, head } : { refused };
  } catch (e) {
    if (e instanceof Refused) return { refused: e.why };
    // The number is for the operator alone: the page says the same whatever the cause, because it would tell that there are notes the steward cannot see.
    deps.log?.(`delete of a shared note did not finish (${size.hide} to hide, ${size.sendBack} to send back): ${failureClass(e)}`);
    throw e;
  }
}

/** Whether a link that this agent asked for may be used now. An agent that is not registered any more counts as blocked. */
export async function agentMayAsk(db: Db, clientId: string): Promise<boolean> {
  const status = (await db.query<{ status: string }>("select status from agents where client_id = $1", [clientId])).rows[0]?.status;
  return status !== undefined && status !== "blocked";
}

type LockedRow = { id: string; org_id: string; scope_id: string; scope_kind: string; status: string; writer_handle: string; target_scope_id: string | null; dek_id: string };
const sealedRow = (r: LockedRow): SealedRow => ({
  id: r.id, orgId: r.org_id, scopeId: r.scope_id, scopeKind: r.scope_kind, status: r.status, writerHandle: r.writer_handle, targetScopeId: r.target_scope_id, dekId: r.dek_id, body: Buffer.alloc(0),
});

interface CascadeSize {
  hide: number;
  sendBack: number;
}
const REWRAP_CONCURRENCY = 8;

/**
 * Hides and returns what was built on `root`, which this transaction erased, and gives the audit entries for it. All of it is locked before the digest is compared,
 * so what the steward agreed to is what happens.
 */
async function withholdCascade(tx: PoolClient, ctx: TransitionApplyCtx, input: { root: string; actionId: ActionId; at: Date; seen: string; size: CascadeSize }): Promise<AuditEntry[]> {
  const { root, actionId, at } = input;
  const plan = (await tx.query<LockedRow & { waiting: boolean }>("select * from witan_withhold_plan($1)", [root])).rows;
  const hide = plan.filter((r) => !r.waiting).map((r) => r.id);
  const back = plan.filter((r) => r.waiting);
  Object.assign(input.size, { hide: hide.length, sendBack: back.length });
  if ((await affectedBy(tx, root)).digest !== input.seen) throw new Refused("changed");
  if (plan.length === 0) return [];
  // A hidden version keeps its wrap, which is the one of a published version; one that goes back gets that of a private note.
  for (let i = 0; i < back.length; i += REWRAP_CONCURRENCY) {
    await Promise.all(back.slice(i, i + REWRAP_CONCURRENCY).map((r) => ctx.rewrapOther(sealedRow(r), privateState(sealedRow(r)))));
  }
  await tx.query("select witan_withhold_apply($1, $2, $3, $4)", [root, hide, back.map((r) => r.id), at]);
  const [first, ...rest] = hide;
  return [
    ...(first === undefined ? [] : [actions.versionWithhold({ actionId, withheld: [first, ...rest] })]),
    ...back.map((r) => actions.versionSystemReject({ actionId, returned: r.id, targetScope: r.target_scope_id as string, cause: "source_removed" })),
  ];
}
