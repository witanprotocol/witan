// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_get (REQ-TOOL-301, 007, 008, 009; REQ-SEC-070). Order: the arguments on their own; the request context; a metadata lookup through the
// request's row-level security; the two-principal check; and only then the decrypt. An ID that is absent, hidden or denied, a version that cannot
// be shown, and a version whose sealed data fails its integrity checks all give the one `NOT_FOUND`. The read is recorded in the same transaction,
// which commits before the result is sent: if it cannot be recorded, nothing is returned.
import { checkVersion } from "../authz/pep.js";
import { loadSealedRows, loadVersionLinks, loadVersionMeta } from "../items/store.js";
import { recordedScope, record } from "../items/read-log.js";
import { openVersions } from "../items/sealing.js";
import type { TokenContext } from "../oauth/tokens.js";
import { INVALID_INPUT, NOT_FOUND, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, renderItems, reporterOf, type ToolDeps } from "./shared.js";
import { WIRE_STATUSES } from "./wire.js";

export async function brainGet(d: ToolDeps, token: TokenContext, args: unknown): Promise<ToolOutcome> {
  if (!validInput("brain_get", args)) return INVALID_INPUT;
  const id = (args as { item_id: string }).item_id;

  const ctx = await establish(d, token, {});
  if (ctx === "unavailable") return UNAVAILABLE;
  try {
    const ref = (await ctx.versionRefs([id]))[0];
    if (!ref || !WIRE_STATUSES.has(ref.status)) return NOT_FOUND;
    const permit = await checkVersion(ctx, ref);
    if (!permit) return NOT_FOUND;

    const opened = await openVersions([permit], { keys: d.keys, ring: d.ring, loadRows: (ids) => loadSealedRows(ctx.client, ids), report: reporterOf(d, ctx) });
    const body = opened.opened.get(permit.id);
    if (!body) return NOT_FOUND;

    const meta = (await loadVersionMeta(ctx.client, [id]))[0];
    const links = (await loadVersionLinks(ctx.client, [id])).get(id);
    if (!meta || !links) return NOT_FOUND;
    const [item] = await renderItems(ctx, d, [{ meta, body, links }]);
    if (!item) return NOT_FOUND;

    await record(ctx.client, ctx.person, [{ versionId: id, recordedScopeId: recordedScope(ref, ctx.person) }]);
    await ctx.commit();
    return success({ item });
  } catch {
    return UNAVAILABLE;
  } finally {
    await ctx.abort().catch(() => undefined);
  }
}
