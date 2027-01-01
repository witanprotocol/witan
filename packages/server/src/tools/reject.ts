// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_reject (REQ-TOOL-701, 702; REQ-SEC-032, REQ-WRT-040). T4 by a steward of the target, through an agent: allowed because it only narrows who can read
// the version. It takes no reason. Order (REQ-TOOL-007): the arguments on their own; the request context; then the one `NOT_FOUND` unless the person
// stewards the scope and may read the version as its steward (its declassifications are done, REQ-AUTHZ-022) and the agent holds `read` and `reject` there;
// then `invalid_state` for a version that is already published. The writer of a version is held to the same rule: as a writer they withdraw.
//
// The version is opened and rendered as the steward sees it now, on the request's transaction, which then ends with the read audit record; the rejection runs on its own connection
// (`rejectVersion`), bound to the proposal that was checked here, with the read of the returned version and the audit record in its transaction.
import { failureClass } from "../authz/context.js";
import { checkReject, checkVersion } from "../authz/pep.js";
import { recordedScope } from "../items/read-log.js";
import { rejectVersion, type RejectInput } from "../items/reject.js";
import { openVersions } from "../items/sealing.js";
import { loadSealedRows, loadVersionLinks, loadVersionMeta } from "../items/store.js";
import type { TokenContext } from "../oauth/tokens.js";
import { KeyringFailure, unavailableOnFailure } from "./get.js";
import { INVALID_INPUT, INVALID_STATE, NOT_FOUND, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, renderItems, reporterOf, unchangedOf, withNames, type ToolDeps } from "./shared.js";
import type { WireItem } from "./wire.js";

export async function brainReject(d: ToolDeps, token: TokenContext, args: unknown): Promise<ToolOutcome> {
  if (!validInput("brain_reject", args)) return INVALID_INPUT;
  const id = (args as { item_id: string }).item_id;

  // No `creates`: a rejection makes no version, so it stays available while writes are paused after a restore, as on the approval page.
  const ctx = await establish(d, token, {});
  if (ctx === "unavailable") return UNAVAILABLE;
  let item: WireItem;
  let input: RejectInput;
  try {
    if (!d.transition || !d.audit) return UNAVAILABLE;
    const ref = (await ctx.versionRefs([id]))[0];
    if (!ref) return NOT_FOUND;
    // `stewardScopes` holds only scopes this agent may read, so this is also the agent's `read` on the target, for a steward who wrote the version too.
    const scope = ref.status === "pending" ? ref.targetScopeId : ref.scopeId;
    if (scope === null || !ctx.stewardScopes.includes(scope)) return NOT_FOUND;
    const permit = await checkVersion(ctx, ref);
    if (!permit || !(await checkReject(ctx, ref))) return NOT_FOUND;
    if (ref.status !== "pending") return INVALID_STATE;
    const proposal = (await ctx.client.query<{ ref: string }>("select ref from proposals where version_id = $1 and state = 'open'", [id])).rows[0];
    if (!proposal) return NOT_FOUND;

    // This call changes a version, so a failure from here on is `unavailable` and logged, the item store's included (REQ-AUTHZ-043): NOT_FOUND would tell
    // the steward that the proposal is gone while it can still be approved.
    const deps: ToolDeps = { ...d, ring: unavailableOnFailure(d.ring) };
    const opened = await openVersions([permit], { keys: d.keys, ring: deps.ring, audit: ctx.audit, loadRows: (ids) => loadSealedRows(ctx.client, ids), report: reporterOf(deps, ctx), unchanged: unchangedOf(deps) });
    const body = opened.opened.get(permit.id);
    const meta = (await loadVersionMeta(ctx.client, [id]))[0];
    const links = (await loadVersionLinks(ctx.client, [id])).get(id);
    if (!body || !meta || !links) return NOT_FOUND;
    // The version as it is once the rejection commits: the same content, `private`, in its writer's private scope and with no target.
    const [shown] = await renderItems(ctx, deps, [{ meta: { ...meta, status: "private", targetScopeId: null, targetScopeKind: null }, body, links }]);
    if (!shown) return NOT_FOUND;
    try {
      // The read is recorded before the version changes (REQ-CRYPT-073), as in `brain_propose`. The record says "content" also when the rejection is then refused.
      await ctx.commit({ ids: [id], as: "content" });
    } catch (e) {
      d.log?.(`brain_reject unavailable, the read could not be recorded: ${failureClass(e)}`);
      return UNAVAILABLE;
    }
    item = shown;
    input = { versionId: id, proposalRef: proposal.ref, orgId: ctx.org, privateScopeId: ctx.privateScopeId, caller: ctx, read: { versionId: id, recordedScopeId: recordedScope(ref, ctx.person) } };
  } catch (e) {
    d.log?.(`brain_reject unavailable before the transition: ${failureClass(e instanceof KeyringFailure ? e.why : e)}`);
    return UNAVAILABLE;
  } finally {
    // The connection goes back before the transition takes its own.
    await ctx.abort().catch(() => undefined);
  }

  // Before the change and on no connection of the request: with the key service down nothing is changed.
  try {
    await withNames(d, [item]);
  } catch (e) {
    d.log?.(`brain_reject unavailable before the transition: ${failureClass(e)}`);
    return UNAVAILABLE;
  }

  try {
    const r = await rejectVersion({ keys: d.keys, ring: d.ring, transition: d.transition, directory: d.context.directory, clock: d.clock, audit: d.audit }, input);
    // Someone else decided it, or its writer took it back, since the checks above: the steward may no longer see it, so nothing is said about why.
    return r.kind === "rejected" ? success({ item }) : NOT_FOUND;
  } catch (e) {
    d.log?.(`brain_reject unavailable: ${failureClass(e)}`);
    return UNAVAILABLE;
  }
}
