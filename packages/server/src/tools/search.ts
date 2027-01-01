// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_search (REQ-TOOL-201, 202, 011, REQ-RET-001 to 013). Order: the arguments on their own, including the cursor (REQ-TOOL-007 step 1: a cursor is
// opened before any stored state is read, and one that is not this caller's, this query's and this `scope_ids`', or has expired, is `invalid_input`);
// the request context, which includes the search index being ready; the filtered, ranked search; the decrypt of the permitted results; their wire
// items; and the read log for every version returned, in the same transaction, committed before the result is sent.
import { failureClass } from "../authz/context.js";
import { record, recordedScope } from "../items/read-log.js";
import type { TokenContext } from "../oauth/tokens.js";
import { InvalidCursor, openCursor, sealCursor, type CursorBinding, type Position } from "../search/cursor.js";
import { search } from "../search/query.js";
import { INVALID_INPUT, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, openItems, overtaken, withNames, type ToolDeps } from "./shared.js";
import type { WireItem } from "./wire.js";

interface SearchArgs {
  query: string;
  scope_ids?: string[];
  limit?: number;
  cursor?: string;
}

export async function brainSearch(d: ToolDeps, token: TokenContext, args: unknown): Promise<ToolOutcome> {
  const turn: { end?: () => void } = {};
  try {
    return await searchInTurn(d, token, args, turn);
  } finally {
    turn.end?.();
  }
}

async function searchInTurn(d: ToolDeps, token: TokenContext, args: unknown, turn: { end?: () => void }, again = false): Promise<ToolOutcome> {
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
      // Last, and before the connection: who waits for a turn holds none, and who waits for the embedder keeps no turn from others.
      turn.end = await d.searches.turn(token.handle);
    },
  });
  if (ctx === "unavailable") return UNAVAILABLE;
  try {
    const page = await search(ctx, { embedder: d.embedder, alarm: d.alarm, ...(d.rebuild ? { stale: d.rebuild } : {}) }, { query: a.query, limit, scopeIds, after, ...(vector ? { vector } : {}) });
    // A permitted version that fails its integrity checks is left out; the page may then be short by that version (REQ-RET-002).
    const shown = await openItems(ctx, d, page.permits);
    const results: WireItem[] = shown.map((s) => s.item);
    const entries = shown.map((s) => ({ versionId: s.permit.id, recordedScopeId: recordedScope(s.permit, ctx.person) }));

    await record(ctx.client, ctx.person, entries);
    const next_cursor = page.next === null ? undefined : sealCursor(d.keys, d.clock, binding, page.next);
    await ctx.commit({ ids: entries.map((e) => e.versionId), as: "content" });
    try {
      await withNames(d, results);
    } catch (e) {
      d.log?.(`brain_search unavailable: names: ${failureClass(e)}`);
      return UNAVAILABLE;
    }
    return success({ results, ...(next_cursor !== undefined ? { next_cursor } : {}) });
  } catch (e) {
    if (overtaken(e) && !again) {
      await ctx.abort().catch(() => undefined);
      // The second try waits for a turn of its own: one that kept the first while it waits could hold up every search.
      turn.end?.();
      delete turn.end;
      return await searchInTurn(d, token, args, turn, true);
    }
    // The index not ready, the embedder or a database failing, the key service, a read log or a read audit that cannot be written: nothing is returned.
    return UNAVAILABLE;
  } finally {
    await ctx.abort().catch(() => undefined);
  }
}
