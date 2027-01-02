// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// What the tools share: their dependencies, the request context step (REQ-TOOL-009, 013), and the rendering of permitted, opened versions as
// wire items. Rendering is where REQ-RET-007 happens: every version a result links to is checked by the enforcement point in one pass, and a link
// to a version the caller may not see is dropped without a trace.
import type { Pool } from "pg";
import type { AccountRecordStore } from "../accounts/store.js";
import { establishContext, ContextRejected, failureClass, type ContextDeps, type Needs, type RequestCtx } from "../authz/context.js";
import { checkVersions } from "../authz/pep.js";
import type { Permit } from "../authz/permit.js";
import type { Audit } from "../audit/index.js";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import type { TransitionDeps } from "../items/transition.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import { KeyServiceUnavailable, type KeyService } from "../crypto/key-service.js";
import type { PersonHandle } from "../directory/types.js";
import { raiseAlert } from "../alerts/raise.js";
import { openScopeNames, openVersions, wrapsAuthenticate, type IntegrityReason, type ItemBody, type OpenContext } from "../items/sealing.js";
import { loadSealedRows, loadVersionLinks, loadVersionMeta, type SealedRow, type VersionLinks, type VersionMeta } from "../items/store.js";
import type { TokenContext } from "../oauth/tokens.js";
import type { Embedder } from "../search/embedder.js";
import type { SearchAlarm } from "../search/query.js";
import type { SearchQueue } from "../search/queue.js";
import { linkedVersionIds, toWireItem, type WireItem } from "./wire.js";

export interface ToolDeps {
  context: ContextDeps;
  keys: KeyService;
  /** The app role's keyring store. */
  ring: OpenContext["ring"];
  clock: Clock;
  embedder: Embedder;
  /** The places and turns of `brain_search`, one for the whole server. */
  searches: SearchQueue;
  labels: Config["labels"];
  /** An enforcement-point deny on a version the search had already filtered in: an invariant violation, raised for the operator (never to the caller). */
  alarm: (a: SearchAlarm) => void;
  /** The transition pool and bounds, for the tools that change a version's state (`brain_propose`, `brain_withdraw`, `brain_reject`). Absent: those answer `unavailable`. */
  transition?: Pick<TransitionDeps, "pool" | "bounds" | "step" | "monotonicMs" | "report">;
  /** The audit append path, for the tools whose action can leave a record (`brain_withdraw`, `brain_reject`). Absent: those answer `unavailable`. */
  audit?: Pick<Audit, "beginFloor" | "assertAppendable" | "append" | "afterCommit" | "newActionId">;
  /** The sealed person records the display names are read from (`withNames`). Absent: no result carries a display name. */
  accounts?: Pick<AccountRecordStore, "openRecords">;
  /** Called by a read between the rows of its versions and their wraps. Only the test entry passes one (TC-CRYPT-032 (g)). */
  readStep?: () => Promise<void>;
  /**
   * The pool of the change check (`unchangedOf`): its own small pool, so a request that holds a connection of the main pool never waits for a second one
   * of it to ask whether its row moved (Cass R3-1). Absent: the main pool is used (tests that build no pool of their own).
   */
  changePool?: Pick<Pool, "query">;
  /** Starts a rebuild of the search projection (the embedder's vectors no longer match the stored ones). */
  rebuild?: () => void;
  /** Where the server's own pages are, for the link of a delete that a person confirms. Absent: that delete answers `unavailable`. */
  publicOrigin?: string;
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
  return async (reason: IntegrityReason, keyId: string): Promise<void> => ctx.afterRelease(async () => write(reason, keyId));
};

/** The sealed rows a read opens, as this request's snapshot has them. */
export const rowsOf = (d: ToolDeps, ctx: Pick<RequestCtx, "client">) => async (ids: readonly string[]): Promise<SealedRow[]> => {
  const rows = await loadSealedRows(ctx.client, ids);
  await d.readStep?.();
  return rows;
};

/**
 * REQ-CRYPT-032 item 3, the first half: whether the version is still as this request's snapshot read it, asked on the change pool, outside the snapshot and without a second connection of the main pool. A version
 * that moved on is left out with a content-free log line and no alert (fix round 1, item 6). A failure to ask counts as unchanged: an alert is raised,
 * never silently dropped. The second half, the second wrap lookup, is in `reopenAfterMiss`.
 */
export const unchangedOf = (d: ToolDeps) => async (row: SealedRow): Promise<boolean> => {
  try {
    const { rows } = await (d.changePool ?? d.context.pool).query<{ u: boolean }>("select witan_version_unchanged($1, $2, $3, $4, $5, $6) as u", [row.id, row.status, row.scopeId, row.writerHandle, row.targetScopeId, row.dekId]);
    if (rows[0]?.u === true) return true;
    d.log?.("integrity: a read overlapped a state change");
    return false;
  } catch {
    return true;
  }
};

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

/**
 * Whether a read failed only because a delete, or another change, of one of its versions ended while it ran (40001, `witan_hold_reads`): it returned and recorded
 * nothing, and a new read sees what is there now. The caller tries once more, on a new context, as `brain_remember` does.
 */
export const overtaken = (e: unknown): boolean => (e as { code?: string } | null)?.code === "40001";

/** A version of the result with everything its wire item is built from. */
export interface Prepared {
  meta: VersionMeta;
  body: ItemBody;
  links: VersionLinks;
}

/**
 * Which of these permitted versions, whose title is not opened, have a wrap that matches their row (REQ-CRYPT-122). Each ID once. A failure is reported as its
 * class only, then the version counts as not visible.
 */
export async function authentic(d: ToolDeps, db: Pick<RequestCtx["client"], "query">, ids: readonly string[], report: (reason: IntegrityReason, keyId: string) => Promise<unknown>): Promise<Set<string>> {
  const rows = await loadSealedRows(db, ids);
  const checks = await wrapsAuthenticate(rows, d.keys, d.ring);
  const unchanged = unchangedOf(d);
  const visible = new Set<string>();
  for (const r of rows) {
    let check = checks.get(r.id);
    if (check && !check.ok && check.reason === "missing_data_key") {
      // The same two steps as `openVersions`: is the row as read, and if so one more lookup, back to back with that check.
      if (!(await unchanged(r))) continue;
      check = (await wrapsAuthenticate([r], d.keys, d.ring)).get(r.id);
    }
    if (check?.ok) visible.add(r.id);
    else if (check) await report(check.reason, r.dekId);
  }
  return visible;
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
  const visible = await authentic(d, ctx.client, permitted, reporterOf(d, ctx));
  const scopeIds = new Set<string>();
  for (const i of items) {
    if (i.meta.scopeKind !== "private") scopeIds.add(i.meta.scopeId);
    const target = i.meta.status === "pending" ? i.meta.targetScopeId : null;
    if (target !== null && ctx.readable.memberScopeIds.has(target)) scopeIds.add(target);
  }
  // A scope name that fails to open hides the versions that must show it (REQ-AUTHZ-043) and raises one content-free alert, off the request path; a scope is
  // not a subject the admin page may show, so the alert names none (REQ-CRYPT-002, REQ-CRYPT-130 items 1 and 8).
  const scopeNames = await openScopeNames(d.keys, ctx.client, [...scopeIds], () => raiseAlert({ pool: d.context.pool, clock: d.clock }, { kind: "scope_name", subject: { type: "none" } }));
  return items.map((i) =>
    toWireItem({
      meta: i.meta,
      body: i.body,
      viewer: ctx.person,
      scopeNames,
      memberScopes: ctx.readable.memberScopeIds,
      visible,
      declared: i.links.declared,
      observed: i.links.observed,
      successors: i.links.successors,
      labels: d.labels,
    }),
  );
}

/**
 * Fills in the display names of the people these items name, each from that person's own record, opened once per call and all on one connection (REQ-PRIN-026 item 4, REQ-PROV-009).
 * A person with no display name, or whose record does not open (the open raises the alert), keeps the bare reference. An outage of the key service or the
 * keyring throws `KeyServiceUnavailable`. Call it only when the request has given its connection back: the opens take one of their own.
 */
export async function withNames<T extends WireItem>(d: Pick<ToolDeps, "accounts">, items: readonly T[]): Promise<readonly T[]> {
  if (!d.accounts) return items;
  const people = items.flatMap((i) => [i.provenance.writer, ...(i.provenance.approver ? [i.provenance.approver] : [])]);
  const opened = await d.accounts.openRecords(people.map((p) => p.id as PersonHandle));
  if ([...opened.values()].some((o) => o.kind === "unavailable")) throw new KeyServiceUnavailable();
  for (const p of people) {
    const o = opened.get(p.id as PersonHandle);
    if (o?.kind === "ok" && o.record.displayName !== undefined) p.display_name = o.record.displayName;
  }
  return items;
}

/** The wire items of these permitted versions, in the same order. One that fails its integrity checks, or that cannot be shown, is left out. The caller commits with the IDs of what it returns (REQ-CRYPT-073). */
export async function openItems(ctx: RequestCtx, d: ToolDeps, permits: readonly Permit[]): Promise<Array<{ permit: Permit; item: WireItem }>> {
  const opened = await openVersions(permits, { keys: d.keys, ring: d.ring, audit: ctx.audit, loadRows: rowsOf(d, ctx), report: reporterOf(d, ctx), unchanged: unchangedOf(d) });
  const shown = permits.filter((p) => opened.opened.has(p.id));
  const ids = shown.map((p) => p.id);
  const metas = new Map((await loadVersionMeta(ctx.client, ids)).map((m) => [m.id, m]));
  const links = await loadVersionLinks(ctx.client, ids);
  const prepared: Array<{ permit: Permit; item: Prepared }> = [];
  for (const permit of shown) {
    const meta = metas.get(permit.id);
    const body = opened.opened.get(permit.id);
    const l = links.get(permit.id);
    if (meta && body && l) prepared.push({ permit, item: { meta, body, links: l } });
  }
  const rendered = await renderItems(ctx, d, prepared.map((p) => p.item));
  return prepared.flatMap((p, i) => {
    const item = rendered[i];
    return item ? [{ permit: p.permit, item }] : [];
  });
}
