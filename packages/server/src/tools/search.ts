// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_search (REQ-TOOL-201, 202, 011, REQ-RET-001 to 013). Order: the arguments on their own, including the cursor (REQ-TOOL-007 step 1: a cursor is
// opened before any stored state is read, and one that is not this caller's, this query's and this `scope_ids`', or has expired, is `invalid_input`);
// the request context, which includes the search index being ready; the filtered, ranked search; the decrypt of the permitted results; their wire
// items; and the read log for every version returned, in the same transaction, committed before the result is sent.
import { loadSealedRows, loadVersionLinks, loadVersionMeta } from "../items/store.js";
import { openVersions } from "../items/sealing.js";
import { record, recordedScope } from "../items/read-log.js";
import type { TokenContext } from "../oauth/tokens.js";
import { InvalidCursor, openCursor, sealCursor, type CursorBinding, type Position } from "../search/cursor.js";
import { search } from "../search/query.js";
import { INVALID_INPUT, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, renderItems, reporterOf, unchangedOf, type Prepared, type ToolDeps } from "./shared.js";
import type { WireItem } from "./wire.js";

interface SearchArgs {
  query: string;
  scope_ids?: string[];
  limit?: number;
  cursor?: string;
}

export async function brainSearch(d: ToolDeps, token: TokenContext, args: unknown): Promise<ToolOutcome> {
  if (!validInput("brain_search", args)) return INVALID_INPUT;
  const a = args as SearchArgs;
  const limit = a.limit ?? 10;
  const scopeIds = a.scope_ids ?? null;
  const binding: CursorBinding = { person: token.handle, agent: token.clientId, query: a.query, scopeIds };

  let after: Position | null = null;
  if (a.cursor !== undefined) {
    try {
      after = openCursor(d.keys, d.clock, binding, a.cursor);
    } catch (e) {
      return e instanceof InvalidCursor ? INVALID_INPUT : UNAVAILABLE;
    }
  }

  // Embedded before the request takes a connection and opens its transaction: the embedder may keep it waiting behind other work for a long time.
  let vector: number[] | undefined;
  const ctx = await establish(d, token, {
    embedder: true,
    projection: true,
    before: async () => {
      vector = (await d.embedder.embed([a.query]))[0];
      if (!vector) throw new Error("the embedder returned no vector");
    },
  });
  if (ctx === "unavailable") return UNAVAILABLE;
  try {
    const page = await search(ctx, { embedder: d.embedder, alarm: d.alarm, ...(d.rebuild ? { stale: d.rebuild } : {}) }, { query: a.query, limit, scopeIds, after, ...(vector ? { vector } : {}) });
    const opened = await openVersions(page.permits, { keys: d.keys, ring: d.ring, audit: ctx.audit, loadRows: (ids) => loadSealedRows(ctx.client, ids), report: reporterOf(d, ctx), unchanged: unchangedOf(d) });
    // A permitted version that fails its integrity checks is left out; the page may then be short by that version (REQ-RET-002).
    const shown = page.permits.filter((p) => opened.opened.has(p.id));
    const ids = shown.map((p) => p.id);
    const metas = new Map((await loadVersionMeta(ctx.client, ids)).map((m) => [m.id, m]));
    const links = await loadVersionLinks(ctx.client, ids);
    const prepared: Array<{ permit: (typeof shown)[number]; item: Prepared }> = [];
    for (const p of shown) {
      const meta = metas.get(p.id);
      const body = opened.opened.get(p.id);
      const l = links.get(p.id);
      if (meta && body && l) prepared.push({ permit: p, item: { meta, body, links: l } });
    }
    const rendered = await renderItems(ctx, d, prepared.map((p) => p.item));
    const results: WireItem[] = [];
    const entries: Array<{ versionId: string; recordedScopeId: string }> = [];
    prepared.forEach((p, i) => {
      const item = rendered[i];
      if (!item) return;
      results.push(item);
      entries.push({ versionId: p.permit.id, recordedScopeId: recordedScope(p.permit, ctx.person) });
    });

    await record(ctx.client, ctx.person, entries);
    const next_cursor = page.next === null ? undefined : sealCursor(d.keys, d.clock, binding, page.next);
    await ctx.commit({ ids: entries.map((e) => e.versionId), as: "content" });
    return success({ results, ...(next_cursor !== undefined ? { next_cursor } : {}) });
  } catch {
    // The index not ready, the embedder or a database failing, the key service, a read log or a read audit that cannot be written: nothing is returned.
    return UNAVAILABLE;
  } finally {
    await ctx.abort().catch(() => undefined);
  }
}
