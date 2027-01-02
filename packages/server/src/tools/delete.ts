// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_delete (REQ-TOOL-901, 012, REQ-AUTHZ-042). T7: the caller's own version in their private scope (`private`, `pending` or a superseded draft) is erased at
// once and for good, with the earlier private drafts that it replaced. Order (REQ-TOOL-007): the arguments on their own; the request context; then the one `NOT_FOUND` unless the version is the caller's own, in
// their private scope, and both principals hold `read` and `delete` on it.
//
// T8 (REQ-TOOL-902, REQ-WRT-027): of a shared version a steward gets a link, and nothing changes. The person opens it, sees what a delete does and confirms on that
// page (`web/delete.ts`). Everybody else gets `NOT_FOUND`, a member who reads the version and its writer too.
//
// Nothing is opened, so a version whose content or key is damaged can be deleted as well. The change runs on its own connection (`eraseVersion`), which checks
// all of it again on the locked row. `reason` is accepted and neither stored nor logged: a private scope has no steward to show it to, and the audit log takes no free text.
import { failureClass } from "../authz/context.js";
import { checkDelete, checkVersion } from "../authz/pep.js";
import { isLoopbackHostname } from "../config.js";
import { ID_PREFIXES, mintId } from "../ids.js";
import { eraseVersion } from "../items/erase.js";
import { DELETE_LINK_LIFE, deleteLinkHash } from "../items/withhold.js";
import type { TokenContext } from "../oauth/tokens.js";
import { deletePath } from "../web/refs.js";
import { INVALID_INPUT, NOT_FOUND, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, overtaken, type ToolDeps } from "./shared.js";

const LINK_MESSAGE = `Nothing is deleted yet. The person must open this link and confirm. It works once, for ${DELETE_LINK_LIFE.words}, and only for them.`;

/** A link goes over https, or over http to the computer it was made on, as in a trial (REQ-WRT-025). */
function mayCarryLink(origin: string | undefined): origin is string {
  if (origin === undefined) return false;
  const { protocol, hostname } = new URL(origin);
  return protocol === "https:" || (protocol === "http:" && isLoopbackHostname(hostname));
}

export async function brainDelete(d: ToolDeps, token: TokenContext, args: unknown, again = false): Promise<ToolOutcome> {
  if (!validInput("brain_delete", args)) return INVALID_INPUT;
  const id = (args as { item_id: string }).item_id;

  // No `creates`: a delete makes no version, so it goes on while writes are paused after a restore.
  const ctx = await establish(d, token, {});
  if (ctx === "unavailable") return UNAVAILABLE;
  try {
    if (!d.transition || !d.audit) return UNAVAILABLE;
    const ref = (await ctx.versionRefs([id]))[0];
    const own = ref?.scopeId === ctx.privateScopeId;
    if (!ref || (own && ref.writerHandle !== ctx.person)) return NOT_FOUND;
    if (!(await checkVersion(ctx, ref)) || !(await checkDelete(ctx, ref))) return NOT_FOUND;
    if (!own) {
      if (!mayCarryLink(d.publicOrigin)) {
        d.log?.("brain_delete unavailable: the link to confirm a delete needs a public address with https, or one on this computer");
        return UNAVAILABLE;
      }
      const link = mintId(ID_PREFIXES.deleteLink);
      const at = d.clock.now();
      const until = new Date(at.getTime() + DELETE_LINK_LIFE.ms);
      const kept = (await ctx.client.query<{ ok: boolean }>("select witan_add_delete_link($1, $2, $3, $4, $5) as ok", [id, deleteLinkHash(link), token.clientId, at, until])).rows[0]?.ok;
      if (!kept) return NOT_FOUND;
      await ctx.commit(null);
      return success({ item_id: id, outcome: "confirmation_required", confirmation_url: `${d.publicOrigin}${deletePath(link)}`, expires_at: until.toISOString(), message: LINK_MESSAGE });
    }
  } catch (e) {
    // Its state changed since this request began.
    if (overtaken(e) && !again) {
      await ctx.abort().catch(() => undefined);
      return await brainDelete(d, token, args, true);
    }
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
