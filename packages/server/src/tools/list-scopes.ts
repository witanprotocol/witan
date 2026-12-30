// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_list_scopes (REQ-TOOL-401, 011; REQ-AUTHZ-035). The set is the readable scopes of the request context, which is the person AND the agent; nothing
// else is looked at, so no count and no cursor depends on a scope outside it. A name that fails to open leaves its scope out (REQ-AUTHZ-043) with
// one content-free alert. No member and no steward is named: `steward` is said of the caller only. A listing carries no item, so nothing goes to the read log.
import { raiseAlert } from "../alerts/raise.js";
import { checkPrivateWrite, checkTargetScope } from "../authz/pep.js";
import { openScopeNames } from "../items/sealing.js";
import type { TokenContext } from "../oauth/tokens.js";
import { InvalidCursor, openCursor, sealCursor, type Position, type ScopeListBinding } from "../search/cursor.js";
import { INVALID_INPUT, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, type ToolDeps } from "./shared.js";
import type { WireScope } from "./wire.js";

interface ListedScope {
  scope: WireScope;
  relations: Array<"member" | "steward">;
  can_propose: boolean;
}

/** The order of the list: the private scope, the groups, the org; by ID within a kind. A name is sealed and may change, so it orders nothing. */
const KIND_ORDER = { private: 0, group: 1, org: 2 } as const;
const isAfter = (s: WireScope, p: Position): boolean => {
  const byKind = KIND_ORDER[s.type] - Number(p.score);
  return byKind > 0 || (byKind === 0 && s.id > p.versionId);
};

export async function brainListScopes(d: ToolDeps, token: TokenContext, given: unknown): Promise<ToolOutcome> {
  // MCP lets a client leave `arguments` out, and this tool requires none.
  const args = given === undefined ? {} : given;
  if (!validInput("brain_list_scopes", args)) return INVALID_INPUT;
  const a = args as { limit?: number; cursor?: string };
  const limit = a.limit ?? 10;
  const binding: ScopeListBinding = { person: token.handle, agent: token.clientId, list: "scopes" };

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
    const ids = ctx.readable.scopeIds;
    const info = await ctx.scopeInfo(ids);
    let failed = false;
    const names = await openScopeNames(d.keys, ctx.client, ids, () => (failed = true));
    // A key service that stopped in between opens no name: that is an outage, not a damaged name, and not a shorter list.
    if (!d.keys.serving()) return UNAVAILABLE;
    if (failed) raiseAlert({ pool: d.context.pool, clock: d.clock }, { kind: "scope_name", subject: { type: "none" } });
    const visible: WireScope[] = ctx.readable.privateReadable ? [{ id: ctx.privateScopeId, type: "private", name: "Private" }] : [];
    for (const id of ids) {
      const type = info.get(id)?.kind;
      const name = names.get(id);
      if (type !== undefined && name !== undefined) visible.push({ id, type, name });
    }
    visible.sort((x, y) => KIND_ORDER[x.type] - KIND_ORDER[y.type] || (x.id < y.id ? -1 : 1));
    const rest = after === null ? visible : visible.filter((s) => isAfter(s, after));
    const page = rest.slice(0, limit);

    // Proposing starts from a note of the caller's own, so an agent that may not write one can propose nowhere (REQ-AUTHZ-042).
    const canWrite = await checkPrivateWrite(ctx);
    const scopes: ListedScope[] = [];
    for (const scope of page) {
      scopes.push({
        scope,
        relations: ctx.stewardScopes.includes(scope.id) ? ["member", "steward"] : ["member"],
        can_propose: scope.type !== "private" && canWrite && (await checkTargetScope(ctx, scope.id)),
      });
    }
    const last = page.at(-1);
    const next_cursor = last && rest.length > page.length ? sealCursor(d.keys, d.clock, binding, { score: String(KIND_ORDER[last.type]), versionId: last.id }) : undefined;
    return success({ scopes, ...(next_cursor !== undefined ? { next_cursor } : {}) });
  } catch {
    return UNAVAILABLE;
  } finally {
    await ctx.abort().catch(() => undefined);
  }
}
