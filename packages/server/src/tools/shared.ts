// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// What the three tools share: their dependencies, the request context step (REQ-TOOL-009, 013), and the rendering of permitted, opened versions as
// wire items. Rendering is where REQ-RET-007 happens: every version a result links to is checked by the enforcement point in one pass, and a link
// to a version the caller may not see is dropped without a trace.
import { establishContext, ContextRejected, failureClass, type ContextDeps, type Needs, type RequestCtx } from "../authz/context.js";
import { checkVersions } from "../authz/pep.js";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import type { TransitionDeps } from "../items/transition.js";
import type { KeyService } from "../crypto/key-service.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import { openScopeNames, wrapsAuthenticate, type IntegrityReason, type ItemBody, type OpenContext } from "../items/sealing.js";
import { loadSealedRows, type SealedRow, type VersionLinks, type VersionMeta } from "../items/store.js";
import type { Pool } from "pg";
import type { TokenContext } from "../oauth/tokens.js";
import type { Embedder } from "../search/embedder.js";
import type { SearchAlarm } from "../search/query.js";
import { linkedVersionIds, toWireItem, type WireItem } from "./wire.js";

export interface ToolDeps {
  context: ContextDeps;
  keys: KeyService;
  /** The app role's keyring store. */
  ring: OpenContext["ring"];
  clock: Clock;
  embedder: Embedder;
  labels: Config["labels"];
  /** An enforcement-point deny on a version the search had already filtered in: an invariant violation, raised for the operator (never to the caller). */
  alarm: (a: SearchAlarm) => void;
  /** The transition pool and bounds, for the tools that change a version's state (`brain_propose`; approve and reject later). Absent: those answer `unavailable`. */
  transition?: Pick<TransitionDeps, "pool" | "bounds" | "step" | "monotonicMs">;
  /** Starts a rebuild of the search projection (the embedder's vectors no longer match the stored ones). */
  rebuild?: () => void;
  /** Content-free operator log (a tool name and a fixed phrase, never an argument, an ID or a result). */
  log?: (m: string) => void;
}

/**
 * The record of an integrity failure of a permitted version; shared so every tool reports the same way. The record is written on the pool, outside the
 * request's transaction (it survives a rollback), and only after the request has given its own connection back: a request never waits for a second
 * connection while it holds the first.
 */
export const reporterOf = (d: ToolDeps, ctx: Pick<RequestCtx, "afterRelease">) => {
  const write = makeIntegrityReporter({ pool: d.context.pool, ring: d.ring, clock: d.clock });
  return async (reason: IntegrityReason, keyId: string, row?: SealedRow): Promise<void> =>
    ctx.afterRelease(async () => {
      // A missing data key may only mean that the version changed state after this request took its snapshot (the old wrap is removed when a transition
      // commits). The row is asked about on the pool, outside the snapshot: an alert only when it is still as the request read it (fix round 1, item 6).
      if (reason === "missing_data_key" && row && !(await unchanged(d.context.pool, row))) {
        d.log?.("integrity: a read overlapped a state change");
        return;
      }
      await write(reason, keyId);
    });
};

/** Whether the version is still as this request's snapshot read it. A failure to ask counts as unchanged: the alert is raised, never silently dropped. */
async function unchanged(pool: Pick<Pool, "query">, row: SealedRow): Promise<boolean> {
  try {
    const { rows } = await pool.query<{ u: boolean }>("select witan_version_unchanged($1, $2, $3, $4, $5) as u", [row.id, row.status, row.scopeId, row.writerHandle, row.targetScopeId]);
    return rows[0]?.u === true;
  } catch {
    return true;
  }
}

/**
 * The context of one call, after validation and before anything is looked up (REQ-TOOL-007, 009). `"unavailable"` means the server cannot decide
 * for anyone right now. A rejected context (disabled user, blocked agent, another org) throws `ContextRejected`, which the endpoint answers with
 * HTTP 401 (REQ-TOOL-013).
 */
export async function establish(d: ToolDeps, token: TokenContext, needs: Needs): Promise<RequestCtx | "unavailable"> {
  try {
    return await establishContext(d.context, token, needs);
  } catch (e) {
    if (e instanceof ContextRejected) throw e;
    d.log?.(`context unavailable: ${failureClass(e)}`);
    return "unavailable";
  }
}

/** A version of the result with everything its wire item is built from. */
export interface Prepared {
  meta: VersionMeta;
  body: ItemBody;
  links: VersionLinks;
}

/**
 * The wire items of these permitted, opened versions, in the same order; `null` for one that cannot be shown. One enforcement-point pass covers every
 * version any of them links to (declared and observed sources, predecessor and successors), and one read opens the names of the scopes they show.
 */
export async function renderItems(ctx: RequestCtx, d: ToolDeps, items: readonly Prepared[]): Promise<Array<WireItem | null>> {
  const linked = [...new Set(items.flatMap((i) => linkedVersionIds(i.meta, i.links)))];
  const refs = await ctx.versionRefs(linked);
  // A linked version is shown only if the reader may read it AND its wrap matches its row (REQ-CRYPT-122): a row a database writer changed so that it
  // looks readable is not visible, and is left out like a version the reader may not read, with no marker (REQ-RET-007). The data key wrap is
  // unwrapped with the AAD built from the row; the body is not decrypted. Comparing stored values alone is not enough (TC-CRYPT-006 matching runs).
  const permitted = (await checkVersions(ctx, refs)).map((p) => p.id);
  const rows = await loadSealedRows(ctx.client, permitted);
  // Once per version in this request (`permitted` has each ID once). A failure is reported as its class only, then the version counts as not visible.
  const report = reporterOf(d, ctx);
  const checks = await wrapsAuthenticate(rows, d.keys, d.ring);
  const visible = new Set<string>();
  for (const r of rows) {
    const check = checks.get(r.id);
    if (check?.ok) visible.add(r.id);
    else if (check) await report(check.reason, r.dekId, r);
  }
  const scopeIds = new Set<string>();
  for (const i of items) {
    if (i.meta.scopeKind !== "private") scopeIds.add(i.meta.scopeId);
    if (i.meta.status === "pending" && i.meta.targetScopeId !== null) scopeIds.add(i.meta.targetScopeId);
  }
  const scopeNames = await openScopeNames(d.keys, ctx.client, [...scopeIds]);
  return items.map((i) =>
    toWireItem({
      meta: i.meta,
      body: i.body,
      viewer: ctx.person,
      scopeNames,
      visible,
      declared: i.links.declared,
      observed: i.links.observed,
      successors: i.links.successors,
      labels: d.labels,
    }),
  );
}
