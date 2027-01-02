// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_get (REQ-TOOL-301, 007, 008, 009; REQ-SEC-070). Order: the arguments on their own; the request context; a metadata lookup through the
// request's row-level security; the two-principal check; and only then the decrypt. An ID that is absent, hidden or denied, a version that cannot
// be shown, and a version whose sealed data fails its integrity checks all give the one `NOT_FOUND`. The read is recorded in the same transaction,
// which commits before the result is sent: if it cannot be recorded, nothing is returned.
import { failureClass } from "../authz/context.js";
import { checkVersion } from "../authz/pep.js";
import { KeyServiceUnavailable } from "../crypto/key-service.js";
import { loadVersionLinks, loadVersionMeta } from "../items/store.js";
import { recordedScope, record } from "../items/read-log.js";
import { openVersions } from "../items/sealing.js";
import type { TokenContext } from "../oauth/tokens.js";
import { INVALID_INPUT, NOT_FOUND, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, overtaken, renderItems, reporterOf, rowsOf, unchangedOf, withNames, type ToolDeps } from "./shared.js";
import { WIRE_STATUSES } from "./wire.js";

/** A keyring call that failed. Only the class matters: `brainGet`, `brainWithdraw` and `brainReject` answer `unavailable` for it. */
export class KeyringFailure extends Error {
  constructor(readonly why: unknown) {
    super("");
  }
}

/** The keyring store with every call turned into `KeyringFailure` when it throws, so a keyring failure can be told from an item store failure. */
export function unavailableOnFailure<R extends object>(ring: R): R {
  return new Proxy(ring, {
    get(target, prop, receiver) {
      const member: unknown = Reflect.get(target, prop, receiver);
      if (typeof member !== "function") return member;
      return async (...args: unknown[]) => {
        try {
          return await (member as (...a: unknown[]) => unknown).apply(target, args);
        } catch (e) {
          throw new KeyringFailure(e);
        }
      };
    },
  });
}

/**
 * The `unavailable` answer, with one line for the operator: the stage and the class of the failure (a decision of the server, a database error code,
 * a pool that gave no connection), never a name, an ID or content. The caller sees nothing but `unavailable`.
 */
function unavailable(d: ToolDeps, stage: "before_permit" | "key_service" | "keyring" | "read_log" | "commit" | "names", e: unknown): ToolOutcome {
  d.log?.(`brain_get unavailable: ${stage}: ${failureClass(e)}`);
  return UNAVAILABLE;
}

export async function brainGet(d: ToolDeps, token: TokenContext, args: unknown, again = false): Promise<ToolOutcome> {
  if (!validInput("brain_get", args)) return INVALID_INPUT;
  const id = (args as { item_id: string }).item_id;

  const ctx = await establish(d, token, {});
  if (ctx === "unavailable") return UNAVAILABLE;
  let permitted = false;
  try {
    const ref = (await ctx.versionRefs([id]))[0];
    if (!ref || !WIRE_STATUSES.has(ref.status)) return NOT_FOUND;
    const permit = await checkVersion(ctx, ref);
    if (!permit) return NOT_FOUND;
    permitted = true;

    // REQ-AUTHZ-043: from here on a failure must not tell a permitted item from an absent one. Only the named causes are `unavailable`: the key service, the
    // keyring (every call through `keyring` below), the read log, the commit, which writes the read audit record, and the names. Anything else, the item store included, is NOT_FOUND.
    const keyring = unavailableOnFailure(d.ring);
    const deps: ToolDeps = { ...d, ring: keyring };
    const opened = await openVersions([permit], { keys: d.keys, ring: keyring, audit: ctx.audit, loadRows: rowsOf(d, ctx), report: reporterOf(deps, ctx), unchanged: unchangedOf(deps) });
    const body = opened.opened.get(permit.id);
    if (!body) return NOT_FOUND;

    const meta = (await loadVersionMeta(ctx.client, [id]))[0];
    const links = (await loadVersionLinks(ctx.client, [id])).get(id);
    if (!meta || !links) return NOT_FOUND;
    const [item] = await renderItems(ctx, deps, [{ meta, body, links }]);
    if (!item) return NOT_FOUND;

    try {
      await record(ctx.client, ctx.person, [{ versionId: id, recordedScopeId: recordedScope(ref, ctx.person) }]);
    } catch (e) {
      if (overtaken(e) && !again) {
        await ctx.abort().catch(() => undefined);
        return await brainGet(d, token, args, true);
      }
      return unavailable(d, "read_log", e);
    }
    try {
      await ctx.commit({ ids: [id], as: "content" });
    } catch (e) {
      return unavailable(d, "commit", e);
    }
    try {
      await withNames(d, [item]);
    } catch (e) {
      return unavailable(d, "names", e);
    }
    return success({ item });
  } catch (e) {
    if (!permitted) return unavailable(d, "before_permit", e);
    if (e instanceof KeyServiceUnavailable) return unavailable(d, "key_service", e);
    if (e instanceof KeyringFailure) return unavailable(d, "keyring", e.why);
    return NOT_FOUND;
  } finally {
    await ctx.abort().catch(() => undefined);
  }
}
