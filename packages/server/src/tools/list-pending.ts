// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_list_pending (REQ-TOOL-501, 502, 011; REQ-AUTHZ-022, 031, 042). Two sets, oldest first: what the person wrote, when the agent may read `private`,
// and what others proposed to a scope the person stewards and the agent may read, once every declassification is done. The candidates come from the
// request's row-level security, each one passes the enforcement point, and nothing else is looked at, so no cursor depends on a hidden version. A version
// the person both wrote and stewards belongs to the first set only. Every version returned goes to the read log and the read audit, committed before the result is sent.
import { checkVersions } from "../authz/pep.js";
import { failureClass, type RequestCtx } from "../authz/context.js";
import { record, recordedScope } from "../items/read-log.js";
import type { TokenContext } from "../oauth/tokens.js";
import { InvalidCursor, openCursor, sealCursor, type PendingListBinding, type Position } from "../search/cursor.js";
import { INVALID_INPUT, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, openItems, overtaken, withNames, type ToolDeps } from "./shared.js";

type Relation = "writer" | "steward";

/** The times one call looks for versions to fill its page. */
const MAX_ROUNDS = 2;

/** The next candidates after `after`, oldest first; the time as whole microseconds, so a position is exact. */
async function candidates(ctx: RequestCtx, relation: Relation | null, scopeId: string | null, after: Position | null, limit: number): Promise<Position[]> {
  // A scope the caller cannot see matches nothing, also for a version the person once proposed to it.
  const targets = scopeId === null ? null : ctx.readable.scopeIds.includes(scopeId) ? [scopeId] : [];
  const { rows } = await ctx.client.query<{ id: string; at: string }>(
    `select id, at::text as at
       from (select id, (extract(epoch from created_at) * 1000000)::bigint as at
               from item_versions
              where status = 'pending'
                and ((writer_handle = $1 and scope_id = $2 and $3) or (writer_handle <> $1 and target_scope_id = any ($4::text[])))
                and ($5::text[] is null or target_scope_id = any ($5::text[]))) v
      where $6::bigint is null or (at, id) > ($6::bigint, $7::text)
      order by v.at, id limit $8`,
    [ctx.person, ctx.privateScopeId, relation !== "steward" && ctx.readable.privateReadable, relation === "writer" ? [] : ctx.stewardScopes, targets, after?.score ?? null, after?.versionId ?? null, limit],
  );
  return rows.map((r) => ({ score: r.at, versionId: r.id }));
}

export async function brainListPending(d: ToolDeps, token: TokenContext, given: unknown, again = false): Promise<ToolOutcome> {
  // MCP lets a client leave `arguments` out, and this tool requires none.
  const args = given === undefined ? {} : given;
  if (!validInput("brain_list_pending", args)) return INVALID_INPUT;
  const a = args as { relation?: Relation; scope_id?: string; limit?: number; cursor?: string };
  const limit = a.limit ?? 10;
  const binding: PendingListBinding = { person: token.handle, agent: token.clientId, list: "pending", relation: a.relation ?? null, scopeId: a.scope_id ?? null };

  let after: Position | null = null;
  if (a.cursor !== undefined) {
    try {
      after = openCursor(d.keys, d.clock, binding, a.cursor);
    } catch (e) {
      return e instanceof InvalidCursor ? INVALID_INPUT : UNAVAILABLE;
    }
  }

  const ctx = await establish(d, token, {});
  if (ctx === "unavailable") return UNAVAILABLE;
  try {
    // One candidate more than is opened says whether there is more. A version that cannot be shown is passed over, and a second round looks for others in
    // its place; there is no third, so that a call opens a bounded number of versions however long the queue is. A page may then be short, or empty with a
    // cursor (REQ-RET-002): the next one starts after the last version looked at.
    const page: Awaited<ReturnType<typeof openItems>> = [];
    let more = true;
    for (let round = 0; more && round < MAX_ROUNDS && page.length < limit; round++) {
      const wanted = limit - page.length;
      const rows = await candidates(ctx, binding.relation, binding.scopeId, after, wanted + 1);
      more = rows.length > wanted;
      const batch = rows.slice(0, wanted);
      const refs = new Map((await ctx.versionRefs(batch.map((p) => p.versionId))).map((r) => [r.id, r]));
      const permits = await checkVersions(ctx, batch.flatMap((p) => refs.get(p.versionId) ?? []));
      // The query only gives what the caller may read: a refusal here is a failed decision or a fault, and the operator is told, as in a search.
      const permitted = new Set(permits.map((p) => p.id));
      for (const p of batch) if (!permitted.has(p.versionId)) d.alarm({ kind: "denied_after_filter", versionId: p.versionId });
      page.push(...(await openItems(ctx, d, permits)));
      after = batch.at(-1) ?? after;
    }

    await record(ctx.client, ctx.person, page.map(({ permit }) => ({ versionId: permit.id, recordedScopeId: recordedScope(permit, ctx.person) })));
    const next_cursor = more && after ? sealCursor(d.keys, d.clock, binding, after) : undefined;
    // What was opened and is not on the page is recorded as not shown.
    await ctx.commit({ ids: page.map(({ permit }) => permit.id), as: "content" });
    try {
      await withNames(d, page.map((p) => p.item));
    } catch (e) {
      d.log?.(`brain_list_pending unavailable: names: ${failureClass(e)}`);
      return UNAVAILABLE;
    }
    const items = page.map(({ permit, item }) => ({ item, relation: permit.writerHandle === ctx.person ? "writer" : "steward" }));
    return success({ items, ...(next_cursor !== undefined ? { next_cursor } : {}) });
  } catch (e) {
    if (overtaken(e) && !again) {
      await ctx.abort().catch(() => undefined);
      return await brainListPending(d, token, given, true);
    }
    // The database, the key service, a read log or a read audit that cannot be written: nothing is returned.
    return UNAVAILABLE;
  } finally {
    await ctx.abort().catch(() => undefined);
  }
}
