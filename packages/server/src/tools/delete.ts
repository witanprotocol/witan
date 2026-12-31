// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_delete (REQ-TOOL-901, 012, REQ-AUTHZ-042). T7: the caller's own version in their private scope (`private`, `pending` or a superseded draft) is erased at
// once and for good, with the earlier private drafts that it replaced. Order (REQ-TOOL-007): the arguments on their own; the request context; then the one `NOT_FOUND` unless the version is the caller's own, in
// their private scope, and both principals hold `read` and `delete` on it.
//
// A shared version is `NOT_FOUND` too, also for a steward of its scope: the confirmation page that REQ-TOOL-902 asks for does not exist yet.
//
// Nothing is opened, so a version whose content or key is damaged can be deleted as well. The change runs on its own connection (`eraseVersion`), which checks
// all of it again on the locked row. `reason` is accepted and neither stored nor logged: a private scope has no steward to show it to, and the audit log takes no free text.
import { failureClass } from "../authz/context.js";
import { checkDelete, checkVersion } from "../authz/pep.js";
import { eraseVersion } from "../items/erase.js";
import type { TokenContext } from "../oauth/tokens.js";
import { INVALID_INPUT, NOT_FOUND, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, type ToolDeps } from "./shared.js";

export async function brainDelete(d: ToolDeps, token: TokenContext, args: unknown): Promise<ToolOutcome> {
  if (!validInput("brain_delete", args)) return INVALID_INPUT;
  const id = (args as { item_id: string }).item_id;

  // No `creates`: a delete makes no version, so it goes on while writes are paused after a restore.
  const ctx = await establish(d, token, {});
  if (ctx === "unavailable") return UNAVAILABLE;
  try {
    if (!d.transition || !d.audit) return UNAVAILABLE;
    const ref = (await ctx.versionRefs([id]))[0];
    if (!ref || ref.writerHandle !== ctx.person || ref.scopeId !== ctx.privateScopeId) return NOT_FOUND;
    if (!(await checkVersion(ctx, ref)) || !(await checkDelete(ctx, ref))) return NOT_FOUND;
  } catch (e) {
    d.log?.(`brain_delete unavailable before the erase: ${failureClass(e)}`);
    return UNAVAILABLE;
  } finally {
    // The connection goes back before the erase takes its own.
    await ctx.abort().catch(() => undefined);
  }

  try {
    const r = await eraseVersion(
      { keys: d.keys, ring: d.ring, transition: d.transition, directory: d.context.directory, clock: d.clock, audit: d.audit, ...(d.log ? { log: d.log } : {}) },
      { versionId: id, caller: ctx },
    );
    // Published or deleted, or the agent lost its right, since the checks above.
    if (r.kind !== "erased") return NOT_FOUND;
    // Only `true` or absent: a `false` would tell a shared version that the caller may not read from none (REQ-TOOL-901 item 3).
    return success({ item_id: id, outcome: "erased", earlier_drafts_erased: r.drafts, ...(r.sharedRemains ? { shared_version_remains: true } : {}) });
  } catch (e) {
    // Nothing changed, or the version is gone and its data key is not yet destroyed: then the resumer does it, and a second call answers `NOT_FOUND`.
    d.log?.(`brain_delete unavailable: ${failureClass(e)}`);
    return UNAVAILABLE;
  }
}
