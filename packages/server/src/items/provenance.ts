// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Write-time provenance (REQ-PROV-007, 011, 012; REQ-SEC-035, 050, 057, 059): the source snapshot of a new version. Taint is recorded when the
// version is written, because it cannot be rebuilt later: the read log it comes from expires at the end of the observation window.
import type { Pool, PoolClient } from "pg";
import { recentReads } from "./read-log.js";

type Db = Pick<Pool | PoolClient, "query">;

/** `request` is a source that is recorded like an observed one and never returned (REQ-PROV-007, REQ-SEC-070 item 5). */
export type SourceKind = "declared" | "observed" | "request" | "chain";

/** One row of `version_sources`: a version ID, the scope it was in when recorded, and the version it was reached through (null when direct). */
export interface SnapshotRow {
  versionId: string;
  recordedScopeId: string;
  viaVersionId: string | null;
  kind: SourceKind;
}

export interface DeclaredSource {
  versionId: string;
  recordedScopeId: string;
}

interface SourceRow {
  version_id: string;
  source_version_id: string;
  recorded_scope_id: string;
  via_version_id: string | null;
  kind: SourceKind;
}

/**
 * The recorded sources of these versions: the rows this request may see, and the rows `witan_source_rows` hands out for the person's own private
 * versions and versions they have read (invisible to this request when its agent has fewer grants than the one that read them).
 */
export async function directRows(db: Db, ids: readonly string[]): Promise<SourceRow[]> {
  if (ids.length === 0) return [];
  const list = [...ids];
  // One after the other: both run on the request's one client, which runs one query at a time. Chain rows are not read here: they are the bulk of the table.
  const seen = await db.query<SourceRow>(
    "select version_id, source_version_id, recorded_scope_id, via_version_id, kind from version_sources where version_id = any($1::text[]) and kind <> 'chain'",
    [list],
  );
  const more = await db.query<SourceRow>(
    "select version_id, source_version_id, recorded_scope_id, via_version_id, kind from witan_source_rows($1::text[]) where kind <> 'chain'",
    [list],
  );
  const byKey = new Map<string, SourceRow>();
  for (const r of [...seen.rows, ...more.rows]) byKey.set(`${r.version_id}\u0000${r.source_version_id}\u0000${r.via_version_id ?? ""}\u0000${r.recorded_scope_id}`, r);
  return [...byKey.values()];
}

interface Edge {
  source_version_id: string;
  via: string;
  recorded_scope_id: string;
}

/**
 * The distinct (source, via) edges recorded by these versions, direct rows and chain rows alike, each direct row reached through its own version, and
 * only the ones that belong in the chain (REQ-SEC-059, ruling of 2026-12-03): none whose recorded scope is a private scope, and none that is already in
 * the effective set with the same recorded scope (`inSet`, parallel arrays of version and scope), because that version is a starting point of the walk.
 * The filtering and the removal of duplicates are done by the database, so a writer's own history never travels to the server.
 */
async function edgesOf(db: Db, ids: readonly string[], inSet: { versions: string[]; scopes: string[] }): Promise<Edge[]> {
  if (ids.length === 0) return [];
  const list = [...ids];
  const rest =
    "and not exists (select 1 from scopes sc where sc.id = r.recorded_scope_id and sc.kind = 'private') " +
    "and (r.source_version_id, r.recorded_scope_id) not in (select * from unnest($2::text[], $3::text[]))";
  const cols = "select distinct r.source_version_id, coalesce(r.via_version_id, r.version_id) as via, r.recorded_scope_id";
  const args = [list, inSet.versions, inSet.scopes];
  // One after the other: both run on the request's one client.
  const seen = await db.query<Edge>(`${cols} from version_sources r where r.version_id = any($1::text[]) ${rest}`, args);
  const more = await db.query<Edge>(`${cols} from witan_source_rows($1::text[]) r where true ${rest}`, args);
  return [...seen.rows, ...more.rows];
}

/** These versions, newest first, as this request may see them; any it cannot see (an own private note hidden from this agent) come last. */
async function newestFirst(db: Db, ids: readonly string[]): Promise<string[]> {
  if (ids.length < 2) return [...ids];
  const { rows } = await db.query<{ id: string }>("select id from item_versions where id = any($1::text[]) order by created_at desc, id", [[...ids]]);
  const known = new Set(rows.map((r) => r.id));
  return [...rows.map((r) => r.id), ...ids.filter((id) => !known.has(id))];
}

/**
 * The source snapshot for a version about to be written by `person`:
 *  1. the declared sources, and the versions returned to the person within W through any agent (observed);
 *  2. the effective source set: those, plus recursively the declared and observed sources of every source that is a version in the writer's own
 *     private scope (REQ-SEC-050), each with the scope it was recorded in;
 *  3. the source chain: for every member of the effective set, its own recorded sources, with the version each was reached through (REQ-SEC-059).
 * An edge appears once for each recorded scope (REQ-SEC-070 item 5). From the declared sources and the read log a version has at most one ordinary row (declared
 * before observed) and, besides it, one `request` row for every other scope it was recorded under with that kind. The writer's own private notes add every direct
 * row they have, each under its own scope. A chain row is one per (version, via, scope) however many paths lead to it.
 * Nothing is truncated; a failure to read throws, and the write fails (REQ-PROV-012).
 */
export async function snapshotForWrite(db: Db, a: { person: string; privateScopeId: string; declared: readonly DeclaredSource[] }): Promise<SnapshotRow[]> {
  const direct = new Map<string, SnapshotRow>(); // by version and recorded scope
  const ordinary = new Set<string>(); // the versions that have their one row of another kind than `request` from the declared sources and the read log
  const pair = (versionId: string, scope: string): string => `${versionId}\u0000${scope}`;
  const put = (versionId: string, recordedScopeId: string, kind: "declared" | "observed"): void => {
    if (ordinary.has(versionId)) return;
    ordinary.add(versionId);
    direct.set(pair(versionId, recordedScopeId), { versionId, recordedScopeId, viaVersionId: null, kind });
  };
  for (const d of a.declared) put(d.versionId, d.recordedScopeId, "declared");
  const observe = (versionId: string, recordedScopeId: string, kind: "observed" | "request"): void => {
    if (kind === "observed") return put(versionId, recordedScopeId, kind);
    const key = pair(versionId, recordedScopeId);
    if (!direct.has(key)) direct.set(key, { versionId, recordedScopeId, viaVersionId: null, kind });
  };
  for (const r of await recentReads(db, a.person)) observe(r.versionId, r.recordedScopeId, r.kind === "request" ? "request" : "observed");

  // The closure through the writer's own private versions: every direct row of theirs is one of this version too, under its own recorded scope, whatever other
  // rows the version has and whichever note is newer. The same version and scope is one row, a `request` only when nothing else has it; an ordinary row is
  // `declared` when this version declares the source itself, and `observed` otherwise.
  // Newest first, and a note that an expanded newer note already holds is not expanded: the stored direct rows of a private note are its whole
  // effective set, closure included, so a member of it brings nothing the newer note did not. A burst of k notes reads one note's rows, not k.
  const declared = new Set(a.declared.map((d) => d.versionId));
  const own = [...direct.values()].filter((r) => r.recordedScopeId === a.privateScopeId).map((r) => r.versionId);
  const expanded = new Set<string>();
  const covered = new Set<string>();
  for (const id of await newestFirst(db, own)) {
    if (covered.has(id)) continue;
    expanded.add(id);
    for (const r of await directRows(db, [id])) {
      const key = pair(r.source_version_id, r.recorded_scope_id);
      const kind = r.kind === "request" ? "request" : declared.has(r.source_version_id) ? "declared" : "observed";
      const known = direct.get(key);
      if (!known || (known.kind === "request" && kind !== "request")) direct.set(key, { versionId: r.source_version_id, recordedScopeId: r.recorded_scope_id, viaVersionId: null, kind });
      if (r.recorded_scope_id === a.privateScopeId) covered.add(r.source_version_id);
    }
  }

  // The chain (REQ-SEC-059, ruling of 2026-12-03): the recorded sources of every member, reached through the member (or through the version its own
  // snapshot recorded), one row per edge (version, via) and recorded scope, so an ancestor reached through two members keeps both edges. It records shared ancestry
  // only: an entry already in the effective set with the same recorded scope is not repeated, and an entry recorded in a private scope is left out.
  // An own private note that a newer expanded note holds adds no edge the newer note's rows do not already give, so its rows are not read.
  const members = [...new Set([...direct.values()].map((r) => r.versionId))].filter((id) => !covered.has(id) || expanded.has(id));
  const set = [...direct.values()];
  const chain = new Map<string, SnapshotRow>();
  for (const r of await edgesOf(db, members, { versions: set.map((x) => x.versionId), scopes: set.map((x) => x.recordedScopeId) })) {
    const key = `${r.source_version_id}\u0000${r.via}\u0000${r.recorded_scope_id}`;
    if (!chain.has(key)) chain.set(key, { versionId: r.source_version_id, recordedScopeId: r.recorded_scope_id, viaVersionId: r.via, kind: "chain" });
  }
  const sortKey = (r: SnapshotRow): string => `${r.versionId}\u0000${r.viaVersionId ?? ""}\u0000${r.recordedScopeId}`;
  const order = (x: SnapshotRow, y: SnapshotRow) => (sortKey(x) < sortKey(y) ? -1 : 1);
  return [...direct.values(), ...chain.values()].sort(order);
}
