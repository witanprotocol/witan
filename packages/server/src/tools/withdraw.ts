// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_withdraw (REQ-TOOL-121, REQ-WRT-036). T15: the caller's own `pending` version is `private` again, with the same ID, content and sources. Order
// (REQ-TOOL-007): the arguments on their own; the request context; then the one `NOT_FOUND` unless the agent holds `write_private` and `read` on `private`
// (REQ-AUTHZ-042) and the version is the caller's own and readable, so a steward who reads another writer's proposal gets it too; then `invalid_state` for a
// version that is not `pending`. The change is bound to the proposal that was open then: a later one of the same version is `invalid_state`. Neither the target scope nor a grant on it is asked: a writer who left the scope can still take the proposal back.
//
// As in `brain_propose`, the result is built on the request's transaction, which then ends with the read audit record; the change runs on its own connection (`withdrawVersion`), which
// checks everything again against the locked row.
//
// A version whose content does not open can be taken back too (REQ-WRT-029 item 2), or it could still be published once its content is repaired. The answer
// is `NOT_FOUND` all the same, as every tool gives for it.
import { failureClass } from "../authz/context.js";
import { checkPrivateWrite, checkVersion } from "../authz/pep.js";
import { IntegrityFailure, openVersions } from "../items/sealing.js";
import { loadSealedRows, loadVersionLinks, loadVersionMeta } from "../items/store.js";
import { withdrawVersion } from "../items/withdraw.js";
import type { TokenContext } from "../oauth/tokens.js";
import { KeyringFailure, unavailableOnFailure } from "./get.js";
import { INVALID_INPUT, INVALID_STATE, NOT_FOUND, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, renderItems, reporterOf, unchangedOf, withNames, type ToolDeps } from "./shared.js";
import type { WireItem } from "./wire.js";

export async function brainWithdraw(d: ToolDeps, token: TokenContext, args: unknown): Promise<ToolOutcome> {
  if (!validInput("brain_withdraw", args)) return INVALID_INPUT;
  const id = (args as { item_id: string }).item_id;

  // No `creates`: a withdraw makes no version, so it goes on while writes are paused after a restore.
  const ctx = await establish(d, token, {});
  if (ctx === "unavailable") return UNAVAILABLE;
  /** Null: the content does not open. */
  let item: WireItem | null = null;
  let proposalRef: string;
  try {
    if (!d.transition || !d.audit) return UNAVAILABLE;
    if (!(await checkPrivateWrite(ctx))) return NOT_FOUND;
    const ref = (await ctx.versionRefs([id]))[0];
    if (!ref || ref.writerHandle !== ctx.person) return NOT_FOUND;
    const permit = await checkVersion(ctx, ref);
    if (!permit) return NOT_FOUND;
    if (ref.status !== "pending") return INVALID_STATE;
    const proposal = (await ctx.client.query<{ ref: string }>("select ref from proposals where version_id = $1 and state = 'open'", [id])).rows[0];
    if (!proposal) return INVALID_STATE;
    proposalRef = proposal.ref;

    // Every check on the version has passed, so a failure from here on is `unavailable` and logged, the item store's included: NOT_FOUND would tell the
    // writer that the note is gone while it is still pending. Only the writer of a pending version they may read gets this far.
    const deps: ToolDeps = { ...d, ring: unavailableOnFailure(d.ring) };
    const opened = await openVersions([permit], { keys: d.keys, ring: deps.ring, audit: ctx.audit, loadRows: (ids) => loadSealedRows(ctx.client, ids), report: reporterOf(deps, ctx), unchanged: unchangedOf(deps) });
    const body = opened.opened.get(permit.id);
    if (body) {
      const meta = (await loadVersionMeta(ctx.client, [id]))[0];
      const links = (await loadVersionLinks(ctx.client, [id])).get(id);
      if (!meta || !links) return NOT_FOUND;
      // The version as it is once the withdraw commits: the same content, `private`, with no target.
      const [shown] = await renderItems(ctx, deps, [{ meta: { ...meta, status: "private", targetScopeId: null, targetScopeKind: null }, body, links }]);
      if (!shown) return NOT_FOUND;
      try {
        // The read is recorded before the version changes (REQ-CRYPT-073), as in `brain_propose`. The record says "content" also when the withdraw is then refused.
        await ctx.commit({ ids: [id], as: "content" });
      } catch (e) {
        d.log?.(`brain_withdraw unavailable, the read could not be recorded: ${failureClass(e)}`);
        return UNAVAILABLE;
      }
      item = shown;
    }
  } catch (e) {
    d.log?.(`brain_withdraw unavailable before the transition: ${failureClass(e instanceof KeyringFailure ? e.why : e)}`);
    return UNAVAILABLE;
  } finally {
    // The connection goes back before the transition takes its own.
    await ctx.abort().catch(() => undefined);
  }

  // Before the change and on no connection of the request: with the key service down nothing is changed.
  try {
    if (item) await withNames(d, [item]);
  } catch (e) {
    d.log?.(`brain_withdraw unavailable before the transition: ${failureClass(e)}`);
    return UNAVAILABLE;
  }

  try {
    const r = await withdrawVersion({ keys: d.keys, ring: d.ring, transition: d.transition, clock: d.clock, audit: d.audit }, { versionId: id, proposalRef, caller: ctx, returned: item !== null });
    if (r.kind === "withdrawn") return item ? success({ item }) : NOT_FOUND;
    // Decided, withdrawn or proposed again since the checks above.
    return r.why === "hidden" ? NOT_FOUND : INVALID_STATE;
  } catch (e) {
    if (!item && e instanceof IntegrityFailure) return NOT_FOUND; // its own key wrap is damaged too: nothing changed
    d.log?.(`brain_withdraw unavailable: ${failureClass(e)}`);
    return UNAVAILABLE;
  }
}
