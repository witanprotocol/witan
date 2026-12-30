// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The audit log section of the admin page (REQ-ADM-060, 061; REQ-AUD-041 item 2, 044, 051): the entries newest first with names opened at render, the
// check of the chain with kept heads, and the download of the current chain head. Nothing resolved here is stored (REQ-AUD-051 item 4).
import type { Clock } from "../clock.js";
import { KeptHeadInvalid, KeptHeadsTooMany, parsePostedKeptHeads } from "../audit/kept-heads.js";
import type { ChainHead, VerifyResult } from "../audit/schema-types.js";
import { CheckRunning, verifyForPage, verifyKeysFromService } from "../audit/verify.js";
import { adminViewerFor, auditEntriesFor, type AdminViewer, type ViewEntry, type ViewRef } from "../audit/view.js";
import { listAccounts } from "../directory/list.js";
import type { Directory, PersonHandle } from "../directory/types.js";
import { InvalidCursor } from "../web/page-cursor.js";
import type { AccountRef, AdminActor, AdminResult, AuditEntryView, AuditPage, AuditPageQuery, AuditRefView, GroupId, GroupRef, ScopeId, ScopeRef } from "./api.js";
import { groupRefs, scopeRefs } from "./refs.js";
import type { SettingsServiceDeps } from "./settings.js";

export interface AuditServiceDeps extends SettingsServiceDeps {
  directory: Directory;
  clock: Clock;
}

/** The admin check of every call (REQ-AUD-051: admins only), from the actor's full page session. */
const viewerOf = (d: AuditServiceDeps, actor: AdminActor): Promise<AdminViewer | null> =>
  adminViewerFor({ pool: d.pool, directory: d.directory }, { handle: actor.handle, kind: "full" });

/** The names of a page's people, scopes, groups and versions' scopes, opened now for this render only (REQ-AUD-051 item 4). */
async function render(d: AuditServiceDeps, entries: readonly ViewEntry[]): Promise<AuditEntryView[]> {
  const handles = new Set<string>();
  const scopeIds = new Set<string>();
  const versionIds = new Set<string>();
  const agentIds = new Set<string>();
  for (const e of entries) {
    for (const a of e.actions) {
      if (a.actorKind === "person" && a.actor !== "") handles.add(a.actor);
      if (a.scope !== undefined) scopeIds.add(a.scope);
    }
    for (const r of e.refs) {
      if (r.type === "agent") agentIds.add(r.id);
      if (r.type === "person") handles.add(r.id);
      else if (r.type === "scope") scopeIds.add(r.id);
      else if (r.type === "version") versionIds.add(r.id);
    }
  }
  const people = new Map<string, AccountRef>();
  for (const h of handles) {
    const l = (await listAccounts({ pool: d.pool, accounts: d.accounts }, h as PersonHandle))[0];
    people.set(h, !l || l.unreadable ? { handle: h as PersonHandle, unreadable: true } : { handle: h as PersonHandle, name: l.name });
  }
  // A version is named by its scope, never by a title (REQ-AUD-051 item 3); only versions the viewer may read are here at all.
  const versionScope = new Map<string, string>();
  if (versionIds.size > 0) {
    const { rows } = await d.pool.query<{ id: string; scope_id: string }>("select id, scope_id from item_versions where id = any($1::text[])", [[...versionIds]]);
    for (const r of rows) {
      versionScope.set(r.id, r.scope_id);
      scopeIds.add(r.scope_id);
    }
  }
  const scopes = await scopeRefs(d.keys, d.pool, { pool: d.pool, clock: d.clock }, [...scopeIds]);
  const groups: Map<GroupId, GroupRef> = entries.some((e) => e.refs.some((r) => r.type === "group")) ? await groupRefs(d.keys, d.pool, { pool: d.pool, clock: d.clock }) : new Map();
  const account = (h: string): AccountRef => people.get(h) ?? { handle: h as PersonHandle, unreadable: true };
  // An agent is named as the agent pages name it: the name it gives now, and its client ID (Uma M1); its reference links the entry to its page (Remy I-2).
  const agentNames = new Map<string, { ref: string; name: string | null; given: boolean }>();
  if (agentIds.size > 0) {
    const { rows } = await d.pool.query<{ client_id: string; ref: string; name: string | null; registration: string }>(
      "select a.client_id, a.ref, coalesce(a.client_name, c.client_name) as name, a.registration from agents a left join oauth_clients c on c.client_id = a.client_id where a.client_id = any($1::text[])",
      [[...agentIds]],
    );
    for (const r of rows) agentNames.set(r.client_id, { ref: r.ref, name: r.name, given: r.registration === "pre_registered" });
  }

  const refView = (r: ViewRef): AuditRefView => {
    if (r.type === "person") return { type: "person", role: r.role, account: account(r.id) };
    if (r.type === "scope") {
      const s = scopes.get(r.id as ScopeId);
      return s ? { type: "scope", role: r.role, scope: s } : { type: "other", refType: "scope", role: r.role, id: r.id };
    }
    if (r.type === "group") {
      const g = groups.get(r.id as GroupId);
      return g ? { type: "group", role: r.role, group: g } : { type: "other", refType: "group", role: r.role, id: r.id };
    }
    if (r.type === "version") {
      const s = scopes.get(versionScope.get(r.id) as ScopeId);
      // A version of the viewer's own private scope has no scope name to show: it is named by its reference, which the viewer may read.
      return s ? { type: "version", role: r.role, scope: s } : { type: "other", refType: "version", role: r.role, id: r.id };
    }
    if (r.type === "agent") {
      const named = agentNames.get(r.id);
      if (named === undefined) return { type: "agent", role: r.role, address: r.id };
      return { type: "agent", role: r.role, address: r.id, ...(named.name !== null ? { name: named.name, ...(named.given ? { given: true as const } : {}) } : {}), ref: named.ref };
    }
    return { type: "other", refType: r.type, role: r.role, id: r.id };
  };

  return entries.map((e) => {
    return {
      time: e.time,
      actionId: e.actionId,
      actions: e.actions.map((a) => ({
        action: a.action,
        actorKind: a.actorKind,
        ...(a.actorKind === "person" && a.actor !== "" ? { actor: account(a.actor) } : {}),
        ...(a.agent !== "" ? { agent: a.agent } : {}),
        attrs: a.attrs,
        ...(a.scope !== undefined && scopes.has(a.scope as ScopeId) ? { scope: scopes.get(a.scope as ScopeId) as ScopeRef } : {}),
        refs: a.refs.map(refView),
      })),
      refs: e.refs.map(refView),
      hasHidden: e.hasHidden,
      ...(e.counts ? { counts: e.counts } : {}),
    };
  });
}

/** One page of entries (REQ-ADM-060). A cursor of another page session, kind or filters, or an expired one, is `invalid_cursor`. */
export async function auditPage(d: AuditServiceDeps, actor: AdminActor, q: AuditPageQuery): Promise<AuditPage> {
  const viewer = await viewerOf(d, actor);
  if (!viewer) return { kind: "page", entries: [] };
  try {
    const res = await auditEntriesFor({ pool: d.pool, directory: d.directory, keys: d.keys, clock: d.clock }, viewer, {
      sessionId: actor.pageSessionId,
      filters: q.filters,
      ...(q.cursor !== undefined ? { cursor: q.cursor } : {}),
    });
    return { kind: "page", entries: await render(d, res.entries), ...(res.newer ? { newer: res.newer } : {}), ...(res.older ? { older: res.older } : {}) };
  } catch (e) {
    if (e instanceof InvalidCursor) return { kind: "invalid_cursor" };
    throw e;
  }
}

const verifyDeps = (d: AuditServiceDeps) => ({ keys: verifyKeysFromService(d.keys), ring: d.ring, pool: d.pool, alerts: { pool: d.pool, clock: d.clock } });

/**
 * Checks the chain with the kept heads posted in the text field (REQ-AUD-041 item 2, 045, REQ-ADM-061) and returns the CLI's `VerifyResult` as the
 * done value. No freshness and no audit record: it changes nothing. One check runs per org at a time (`check_running`).
 */
export async function checkLog(d: AuditServiceDeps, actor: AdminActor, input: { heads: string }): Promise<AdminResult<VerifyResult>> {
  if (!(await viewerOf(d, actor))) return { kind: "not_admin" };
  let kept: ChainHead[];
  try {
    kept = parsePostedKeptHeads(input.heads);
  } catch (e) {
    if (e instanceof KeptHeadsTooMany) return { kind: "invalid", fields: { heads: "heads_too_many" }, input: { heads: input.heads } };
    if (e instanceof KeptHeadInvalid) return { kind: "invalid", fields: { heads: "heads_invalid" }, input: { heads: input.heads } };
    throw e;
  }
  try {
    // The page shows the result (`value`) and no done line; the contract has no key of its own for a check, so this is the one the page's tests use.
    return { kind: "done", line: "alert_seen", value: await verifyForPage(verifyDeps(d), kept) };
  } catch (e) {
    if (e instanceof CheckRunning) return { kind: "refused", reason: "check_running" };
    throw e;
  }
}

/**
 * The current chain head for download (REQ-AUD-044, REQ-ADM-061), or null. As `witan audit head`, a head is given only for a log that verifies intact
 * now; a log that is broken or cannot be checked gives none. It is a check like the one above, under the same one-per-org lock: while another runs, none.
 */
export async function chainHead(d: AuditServiceDeps, actor: AdminActor): Promise<ChainHead | null> {
  if (!(await viewerOf(d, actor))) return null;
  try {
    const r = await verifyForPage(verifyDeps(d), []);
    return r.result === "intact" ? r.head : null;
  } catch (e) {
    if (e instanceof CheckRunning) return null;
    throw e;
  }
}
