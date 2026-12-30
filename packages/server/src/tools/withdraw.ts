// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_withdraw (REQ-TOOL-121, REQ-WRT-036). T15: the caller's own `pending` version is `private` again, with the same ID, content and sources. Order
// (REQ-TOOL-007): the arguments on their own; the request context; then the one `NOT_FOUND` unless the agent holds `write_private` and `read` on `private`
// (REQ-AUTHZ-042) and the version is the caller's own and readable, so a steward who reads another writer's proposal gets it too; then `invalid_state` for a
// version that is not `pending`. Neither the target scope nor a grant on it is asked: a writer who left the scope can still take the proposal back.
//
// As in `brain_propose`, the result is built on the request's transaction, which then ends with the read audit record; the change runs on its own connection (`withdrawVersion`), which
// checks everything again against the locked row.
//
// A version whose content does not open can be taken back too (REQ-WRT-029 item 2), or it could still be published once its content is repaired. The answer
// is `NOT_FOUND` all the same, as every tool gives for it.
import { failureClass } from "../authz/context.js";
import { checkPrivateWrite, checkVersion } from "../authz/pep.js";
import { KeyServiceUnavailable } from "../crypto/key-service.js";
import { IntegrityFailure, openVersions } from "../items/sealing.js";
import { loadSealedRows, loadVersionLinks, loadVersionMeta } from "../items/store.js";
import { withdrawVersion } from "../items/withdraw.js";
import type { TokenContext } from "../oauth/tokens.js";
import { KeyringFailure, unavailableOnFailure } from "./get.js";
import { INVALID_INPUT, INVALID_STATE, NOT_FOUND, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, renderItems, reporterOf, unchangedOf, type ToolDeps } from "./shared.js";
import type { WireItem } from "./wire.js";

export async function brainWithdraw(d: ToolDeps, token: TokenContext, args: unknown): Promise<ToolOutcome> {
  if (!validInput("brain_withdraw", args)) return INVALID_INPUT;
  const id = (args as { item_id: string }).item_id;

  // No `creates`: a withdraw makes no version, so it goes on while writes are paused after a restore.
  const ctx = await establish(d, token, {});
  if (ctx === "unavailable") return UNAVAILABLE;
  let permitted = false;
  /** Null: the content does not open. */
  let item: WireItem | null = null;
  try {
    if (!d.transition || !d.audit) return UNAVAILABLE;
    if (!(await checkPrivateWrite(ctx))) return NOT_FOUND;
    const ref = (await ctx.versionRefs([id]))[0];
    if (!ref || ref.writerHandle !== ctx.person) return NOT_FOUND;
    const permit = await checkVersion(ctx, ref);
    if (!permit) return NOT_FOUND;
    if (ref.status !== "pending") return INVALID_STATE;
    permitted = true;

    // From here on as `brain_get`: only the key service and the keyring are `unavailable` (REQ-AUTHZ-043).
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
    if (permitted && !(e instanceof KeyServiceUnavailable) && !(e instanceof KeyringFailure)) return NOT_FOUND;
    d.log?.(`brain_withdraw unavailable before the transition: ${failureClass(e instanceof KeyringFailure ? e.why : e)}`);
    return UNAVAILABLE;
  } finally {
    // The connection goes back before the transition takes its own.
    await ctx.abort().catch(() => undefined);
  }

  try {
    const r = await withdrawVersion({ keys: d.keys, ring: d.ring, transition: d.transition, clock: d.clock, audit: d.audit }, { versionId: id, caller: ctx, returned: item !== null });
    if (!item) return NOT_FOUND;
    if (r.kind === "withdrawn") return success({ item });
    // Decided or withdrawn since the checks above.
    return r.why === "hidden" ? NOT_FOUND : INVALID_STATE;
  } catch (e) {
    if (!item && e instanceof IntegrityFailure) return NOT_FOUND; // its own key wrap is damaged too: nothing changed
    d.log?.(`brain_withdraw unavailable: ${failureClass(e)}`);
    return UNAVAILABLE;
  }
}
