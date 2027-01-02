// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_propose (REQ-TOOL-111, 112; REQ-WRT-035, 037; REQ-SEC-024, 036, 037). T14: the writer's own `private` version becomes `pending` with a target scope,
// keeping its ID, content and sources. Order (REQ-TOOL-007, 111): the arguments on their own; the request context; then everything about named things,
// each failure the one `NOT_FOUND`: the agent's `write_private` and `read` on `private` (an agent without either sees nothing, Kai PI9), the target scope
// (a member, the `propose` grant, a group or org scope of this org), the version (the caller's own, readable by this agent); then `invalid_input` for a
// correction proposed away from its predecessor's scope (REQ-WRT-030); then `invalid_state` for a version that is not `private`.
//
// The state change runs through `transitionVersion` on its own connection (REQ-CRYPT-032): the version row is locked, the version is checked again against
// the locked row, the data key gets its `pending` wrap, the version moves and the requirement is computed, all in one transaction. The request's own
// transaction has ended by then, so a request never holds two connections. The result is built from the version as it will be, before that.
import { failureClass } from "../authz/context.js";
import { checkPrivateWrite, checkTargetScope, checkVersion } from "../authz/pep.js";
import { KeyServiceUnavailable } from "../crypto/key-service.js";
import { openVersions } from "../items/sealing.js";
import { openProposal, requirementScopes, storedSnapshot } from "../items/declass.js";
import { storedListedScopes } from "../items/listed.js";
import { loadSealedRows, loadVersionLinks, loadVersionMeta, insertEvents, predecessorScope } from "../items/store.js";
import { record } from "../items/read-log.js";
import { retryOnDeadlock } from "../items/reject.js";
import { transitionVersion, type TransitionSpec } from "../items/transition.js";
import type { TokenContext } from "../oauth/tokens.js";
import { INVALID_INPUT, INVALID_STATE, NOT_FOUND, REPLACED_SINCE, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, renderItems, reporterOf, unchangedOf, withNames, type ToolDeps } from "./shared.js";

type Refusal = "invalid_state" | "invalid_input" | "hidden" | "gone";

/**
 * REQ-WRT-030: a correction of a version in a group or org scope goes to that scope only, whatever has become of the version. One whose predecessor cannot be
 * found fits no target, because nobody can say where it belongs.
 */
function targetFitsPredecessor(pred: Awaited<ReturnType<typeof predecessorScope>>, targetId: string): boolean {
  return pred === null || (pred !== "unknown" && (pred.kind === "private" || pred.id === targetId));
}

/**
 * Whether the caller's own version corrects a version of this scope that was replaced, hidden or deleted: it can never be published (REQ-TOOL-111). Asked only for a
 * person and an agent who may read the scope. For any other nothing tells the two cases apart.
 */
const correctsOneThatIsGone = (pred: Awaited<ReturnType<typeof predecessorScope>>, targetId: string): boolean =>
  pred !== null && pred !== "unknown" && pred.kind !== "private" && pred.id === targetId && pred.status !== "published";

export async function brainPropose(d: ToolDeps, token: TokenContext, args: unknown): Promise<ToolOutcome> {
  if (!validInput("brain_propose", args)) return INVALID_INPUT;
  const { item_id: itemId, target_scope_id: targetId } = args as { item_id: string; target_scope_id: string };

  // No `creates`: proposing makes no new version, so it goes on while writes are paused after a restore (a write with a target does not, Kai R2-B1).
  const ctx = await establish(d, token, {});
  if (ctx === "unavailable") return UNAVAILABLE;

  let item: NonNullable<Awaited<ReturnType<typeof renderItems>>[number]>;
  let targetKind: "group" | "org";
  try {
    if (!d.transition) return UNAVAILABLE;
    if (!(await checkPrivateWrite(ctx))) return NOT_FOUND;
    if (!(await checkTargetScope(ctx, targetId))) return NOT_FOUND;
    const scope = (await ctx.scopeInfo([targetId])).get(targetId);
    if (!scope || scope.orgId !== ctx.org || (scope.kind !== "group" && scope.kind !== "org")) return NOT_FOUND;
    targetKind = scope.kind;

    const ref = (await ctx.versionRefs([itemId]))[0];
    if (!ref || ref.writerHandle !== ctx.person) return NOT_FOUND;
    const permit = await checkVersion(ctx, ref);
    if (!permit) return NOT_FOUND;

    // REQ-WRT-030: a correction whose predecessor is in a group or org scope is proposed to that scope only.
    // A version that has left the private scope goes nowhere: its state decides below.
    const pred = ref.scopeId === ctx.privateScopeId ? await predecessorScope(ctx.client, itemId) : null;
    if (!targetFitsPredecessor(pred, targetId)) return INVALID_INPUT;
    if (ref.status !== "private") return INVALID_STATE;
    if (ctx.readable.scopeIds.includes(targetId) && correctsOneThatIsGone(pred, targetId)) return REPLACED_SINCE;

    const report = reporterOf(d, ctx);
    const opened = await openVersions([permit], { keys: d.keys, ring: d.ring, audit: ctx.audit, loadRows: (ids) => loadSealedRows(ctx.client, ids), report, unchanged: unchangedOf(d) });
    const body = opened.opened.get(permit.id);
    const meta = (await loadVersionMeta(ctx.client, [itemId]))[0];
    const links = (await loadVersionLinks(ctx.client, [itemId])).get(itemId);
    if (!body || !meta || !links) return NOT_FOUND;
    // The version as it will be once the transition commits: the same ID and content, now `pending` with its target.
    const [shown] = await renderItems(ctx, d, [{ meta: { ...meta, status: "pending", targetScopeId: targetId, targetScopeKind: targetKind }, body, links }]);
    if (!shown) return NOT_FOUND;
    // The read is recorded before the version changes (REQ-CRYPT-073): a record that cannot be written leaves the version as it was. It says "content" also
    // when the transition below is then refused, because by then it is written.
    await ctx.commit({ ids: [itemId], as: "content" });
    item = shown;
  } catch (e) {
    if (e instanceof KeyServiceUnavailable) return UNAVAILABLE;
    d.log?.(`brain_propose unavailable before the transition: ${failureClass(e)}`);
    return UNAVAILABLE;
  } finally {
    // Nothing was written on the request's transaction; the connection goes back before the transition takes its own.
    await ctx.abort().catch(() => undefined);
  }

  // Before the change and on no connection of the request: with the key service down nothing is changed.
  try {
    await withNames(d, [item]);
  } catch (e) {
    d.log?.(`brain_propose unavailable before the transition: ${failureClass(e)}`);
    return UNAVAILABLE;
  }

  const why: { refusal: Refusal | null } = { refusal: null };
  const spec: TransitionSpec = {
    versionId: itemId,
    // The transition runs as the app role under the same row-level security settings as this request (fix round 1, item 1).
    settings: ctx.rlsSettings,
    // Everything is checked again against the locked row: a version that moved or changed hands since the checks above is not proposed.
    decide: async (tx, row) => {
      if (row.writerHandle !== ctx.person || row.scopeId !== ctx.privateScopeId) {
        why.refusal = "hidden";
        return null;
      }
      const target = (await tx.query<{ org_id: string; kind: string }>("select org_id, kind from scopes where id = $1", [targetId])).rows[0];
      if (!target || target.org_id !== ctx.org || (target.kind !== "group" && target.kind !== "org")) {
        why.refusal = "hidden";
        return null;
      }
      // The predecessor's scope through the definer function, as the request's own check reads it: the predecessor may be a version the policy hides.
      if (!targetFitsPredecessor(await predecessorScope(tx, itemId), targetId)) {
        why.refusal = "invalid_input";
        return null;
      }
      if (row.status !== "private") {
        why.refusal = "invalid_state";
        return null;
      }
      // Serialised with the reject and the delete of a source (migration 0091): the shared sources and those of another writer are held for share before anything is
      // read from them. One that commits first is seen by the requirements and by the check of the corrected version; one that has not is made to wait, and
      // then finds this proposal in its cascade (REQ-SEC-038, 051).
      await tx.query("select witan_lock_proposal_sources($1)", [itemId]);
      if (ctx.readable.scopeIds.includes(targetId) && correctsOneThatIsGone(await predecessorScope(tx, itemId), targetId)) {
        why.refusal = "gone";
        return null;
      }
      return { status: "pending", scopeKind: "private", scopeId: row.scopeId, writerHandle: row.writerHandle, targetScopeId: targetId };
    },
    apply: async (tx) => {
      const at = d.clock.now();
      // The proposal and its requirements are written while the version is still private: once it is pending, the writer's connection cannot change
      // either (migration 0047). The requirement is computed from the snapshot stored with the version, never from what the caller sends now (REQ-WRT-035, 037).
      const scopes = await requirementScopes(tx, { rows: await storedSnapshot(tx, itemId), listed: await storedListedScopes(tx, itemId), targetScopeId: targetId, ownPrivateScopeId: ctx.privateScopeId });
      await openProposal(tx, { versionId: itemId, writerHandle: ctx.person, targetScopeId: targetId, scopeIds: scopes, at });
      await tx.query("update item_versions set status = 'pending', target_scope_id = $2, target_scope_kind = $3 where id = $1 and status = 'private'", [itemId, targetId, targetKind]);
      await insertEvents(tx, itemId, ["propose"], ctx.person, at);
      // The caller is shown the version as it now is, so the new view is in the read log in the same transaction as the change (REQ-SEC-070 item 1).
      await record(tx, ctx.person, [{ versionId: itemId, recordedScopeId: ctx.privateScopeId }]);
    },
  };
  try {
    const transition = d.transition;
    const r = await retryOnDeadlock(() => transitionVersion({ keys: d.keys, ring: d.ring, ...transition }, spec));
    if (r.kind === "stale") return why.refusal === "invalid_input" ? INVALID_INPUT : why.refusal === "gone" ? REPLACED_SINCE : why.refusal === "invalid_state" ? INVALID_STATE : NOT_FOUND;
    return success({ item });
  } catch (e) {
    d.log?.(`brain_propose unavailable: ${failureClass(e)}`);
    return UNAVAILABLE;
  }
}
