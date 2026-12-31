// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Titles seen in a list (REQ-SEC-084). A title is not a read: it makes no source and no chain. A version keeps only the scopes of the titles its writer had seen,
// and when it is proposed each of them, but for the target, asks its steward as an incompatible source does (`requirementScopes`, `items/declass.ts`). Which titles
// they were is in the read log for the observation window and nowhere else.
import type { Pool, PoolClient } from "pg";
import type { SnapshotRow } from "./provenance.js";
import { directRows } from "./provenance.js";
import { recentListed } from "./read-log.js";

type Db = Pick<Pool | PoolClient, "query">;

/**
 * The listed scopes of a version about to be written by `person` with this snapshot (item 3): (a) every scope a title was recorded under within the window; (b) for
 * a listed version in the writer's own private scope, the scopes of its sources and its own listed scopes; (c) the listed scopes of every member of the source set
 * in that private scope. Without the writer's own private scope, the org scope and the scopes the source set already holds. Sorted.
 */
export async function listedScopesForWrite(db: Db, a: { person: string; privateScopeId: string; snapshot: readonly SnapshotRow[] }): Promise<string[]> {
  const seen = await recentListed(db, a.person);
  const direct = a.snapshot.filter((r) => r.kind !== "chain");
  const isOwn = (r: { recordedScopeId: string }): boolean => r.recordedScopeId === a.privateScopeId;
  const ownSeen = [...new Set(seen.filter(isOwn).map((r) => r.versionId))];
  const scopes = new Set(seen.map((r) => r.recordedScopeId));
  for (const r of await directRows(db, ownSeen)) scopes.add(r.recorded_scope_id);
  for (const s of await ownListedScopes(db, [...ownSeen, ...direct.filter(isOwn).map((r) => r.versionId)])) scopes.add(s);
  for (const s of [a.privateScopeId, ...direct.map((r) => r.recordedScopeId)]) scopes.delete(s);
  if (scopes.size === 0) return [];
  const { rows } = await db.query<{ id: string }>("select id from scopes where id = any($1::text[]) and kind = 'org'", [[...scopes]]);
  for (const r of rows) scopes.delete(r.id);
  return [...scopes].sort();
}

/** The listed scopes of these versions of the person's own, whichever of them the agent of this request may read (migration 0086). */
async function ownListedScopes(db: Db, ids: readonly string[]): Promise<string[]> {
  if (ids.length === 0) return [];
  const { rows } = await db.query<{ s: string }>("select witan_own_listed_scopes($1::text[]) as s", [[...new Set(ids)]]);
  return rows.map((r) => r.s);
}

export async function insertListedScopes(db: Db, versionId: string, scopeIds: readonly string[]): Promise<void> {
  if (scopeIds.length === 0) return;
  await db.query("insert into version_listed_scopes (version_id, scope_id) select $1, s from unnest($2::text[]) as t(s)", [versionId, [...scopeIds]]);
}

/** The listed scopes stored with a version the connection can read. */
export async function storedListedScopes(db: Db, versionId: string): Promise<string[]> {
  const { rows } = await db.query<{ scope_id: string }>("select scope_id from version_listed_scopes where version_id = $1 order by scope_id", [versionId]);
  return rows.map((r) => r.scope_id);
}
