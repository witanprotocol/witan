// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The declassification requirement of a proposal (REQ-WRT-037, REQ-SEC-036, REQ-SEC-037, REQ-SEC-059). When a version is proposed (T2 or T14) every source in
// its stored snapshot is checked against the target scope: a source whose recorded scope is the org scope, the target itself or the writer's own private
// scope is compatible, every other one is not, and so is every version the removed-source walk reaches, judged by the scope recorded in the snapshot as if
// it still existed. One requirement is made per distinct recorded scope of an incompatible source (call 16 Q4), and per scope of a title the writer had seen (REQ-SEC-084); a steward of that scope has to confirm it
// before the proposal reaches the stewards of the target. Nothing here names a title, a content or a source in a result: it keeps scope IDs only.
import type { Pool, PoolClient } from "pg";
import type { SnapshotRow } from "./provenance.js";

type Db = Pick<Pool | PoolClient, "query">;

/** A version the check applies to: its ID, and the scope it was recorded in. */
export interface Reached {
  versionId: string;
  recordedScopeId: string;
}

/**
 * The versions the check covers (REQ-SEC-059): every member of the effective source set, and, through every version that does not pass removals on, those among
 * the entries the snapshot recorded as reached through it that do not either, recursively. A source behind one that passes removals on is not checked: it counts
 * only as a member of the effective source set. `notPassing` holds the versions that do not (see the function of that name). Cycles end (each
 * version once), and the depth is bounded by the number of rows, which are finite. Pure: the rows are the snapshot of one version.
 */
export function removedSourceWalk(rows: readonly SnapshotRow[], notPassing: ReadonlySet<string>): Reached[] {
  const out = new Map<string, Reached>();
  const queue: string[] = [];
  const expanded = new Set<string>();
  const add = (versionId: string, recordedScopeId: string): void => {
    const key = `${versionId}\u0000${recordedScopeId}`;
    if (out.has(key)) return;
    out.set(key, { versionId, recordedScopeId });
    queue.push(versionId);
  };
  for (const r of rows) if (r.kind !== "chain") add(r.versionId, r.recordedScopeId);
  while (queue.length > 0) {
    const node = queue.shift() as string;
    if (expanded.has(node) || !notPassing.has(node)) continue;
    expanded.add(node);
    for (const r of rows) if (r.kind === "chain" && r.viaVersionId === node && notPassing.has(r.versionId)) add(r.versionId, r.recordedScopeId);
  }
  return [...out.values()];
}

/** The versions among these that are removed now (gone, withheld or erased). Through a function, because a removed source may be one the caller cannot read. */
export async function removedAmong(db: Db, ids: readonly string[]): Promise<Set<string>> {
  if (ids.length === 0) return new Set();
  const { rows } = await db.query<{ witan_removed_versions: string }>("select witan_removed_versions($1::text[])", [[...new Set(ids)]]);
  return new Set(rows.map((r) => r.witan_removed_versions));
}

/**
 * The versions of this snapshot that do not pass removals on (REQ-SEC-059): all but those that are `published` or `superseded` in the shared place the snapshot
 * recorded for them. So also a proposal that went back or still waits, and one that was published in another place.
 */
export async function notPassing(db: Db, rows: readonly SnapshotRow[]): Promise<Set<string>> {
  if (rows.length === 0) return new Set();
  const found = await db.query<{ id: string }>("select witan_sources_not_passing($1::text[], $2::text[]) as id", [rows.map((r) => r.versionId), rows.map((r) => r.recordedScopeId)]);
  return new Set(found.rows.map((r) => r.id));
}

/**
 * The recorded scopes that need a declassification for this snapshot, proposed to `targetScopeId` by the owner of `ownPrivateScopeId`: the distinct
 * recorded scopes of every incompatible version the walk reaches. A scope that no longer exists, or a private scope that is not the writer's, is
 * incompatible (fail closed). `listed` holds the listed scopes of the version, which count as recorded scopes of a source here (REQ-SEC-084 item 5). Sorted, so
 * the same snapshot always gives the same list.
 */
export async function requirementScopes(db: Db, a: { rows: readonly SnapshotRow[]; listed: readonly string[]; targetScopeId: string; ownPrivateScopeId: string }): Promise<string[]> {
  const reached = removedSourceWalk(a.rows, await notPassing(db, a.rows));
  const scopeIds = [...new Set([...reached.map((r) => r.recordedScopeId), ...a.listed])];
  if (scopeIds.length === 0) return [];
  const { rows } = await db.query<{ id: string; kind: string }>("select id, kind from scopes where id = any($1::text[])", [scopeIds]);
  const kind = new Map(rows.map((r) => [r.id, r.kind]));
  return scopeIds.filter((id) => !(kind.get(id) === "org" || id === a.targetScopeId || id === a.ownPrivateScopeId)).sort();
}

/** The snapshot of a stored version as the transition's connection reads it (the app role, under the caller's settings; the caller wrote the version). */
export async function storedSnapshot(db: Db, versionId: string): Promise<SnapshotRow[]> {
  const { rows } = await db.query<{ source_version_id: string; recorded_scope_id: string; via_version_id: string | null; kind: SnapshotRow["kind"] }>(
    "select source_version_id, recorded_scope_id, via_version_id, kind from version_sources where version_id = $1",
    [versionId],
  );
  return rows.map((r) => ({ versionId: r.source_version_id, recordedScopeId: r.recorded_scope_id, viaVersionId: r.via_version_id, kind: r.kind }));
}

/** T2 (the request's own transaction, the app role): the requirements of a new proposal, each `required`. The proposal row carries the "computed" mark. */
export async function recordRequirements(db: Db, versionId: string, scopeIds: readonly string[], at: Date): Promise<void> {
  if (scopeIds.length === 0) return;
  await db.query("insert into declassifications (proposal_version_id, recorded_scope_id, created_at) select $1, s, $3 from unnest($2::text[]) as t(s)", [versionId, [...scopeIds], at]);
}

/**
 * T14 (the transition's connection, the owner): opens the proposal of this version for this target, creating it or opening it again after a withdrawal
 * or a rejection, and sets its requirements from scratch: a requirement that is still needed is `required` again, one that no longer is is `void`.
 */
export async function openProposal(db: Db, a: { versionId: string; writerHandle: string; targetScopeId: string; scopeIds: readonly string[]; at: Date }): Promise<void> {
  await db.query(
    `insert into proposals (version_id, writer_handle, target_scope_id, state, created_at, requirements_computed_at) values ($1, $2, $3, 'open', $4, $4)
     on conflict (version_id) do update set target_scope_id = excluded.target_scope_id, state = 'open', decided_at = null, decided_by = null,
                                            requirements_computed_at = excluded.requirements_computed_at, ref = gen_random_uuid()`,
    [a.versionId, a.writerHandle, a.targetScopeId, a.at],
  );
  await db.query(
    `update declassifications set state = 'void', confirmed_by = null, confirmed_at = null
      where proposal_version_id = $1 and not (recorded_scope_id = any($2::text[]))`,
    [a.versionId, [...a.scopeIds]],
  );
  if (a.scopeIds.length > 0) {
    await db.query(
      `insert into declassifications (proposal_version_id, recorded_scope_id, created_at) select $1, s, $3 from unnest($2::text[]) as t(s)
       on conflict (proposal_version_id, recorded_scope_id) do update set state = 'required', confirmed_by = null, confirmed_at = null, created_at = excluded.created_at`,
      [a.versionId, [...a.scopeIds], a.at],
    );
  }
}

/**
 * The people who may confirm the declassification of recorded scope S for this proposal (REQ-SEC-037): a steward of S who is also a member of every
 * other recorded scope that has a requirement of the same proposal, because the proposal's content may carry any of them. Admins are the stewards of
 * the org scope, and every active person is a member of it. When a direct source of the proposal has the kind `request`, the steward is a member of every
 * recorded scope of its direct sources, compatible or not (REQ-SEC-070 item 5). Evaluated when the page is shown and again at confirm. It runs as a database function that
 * reads every requirement of the proposal whatever the caller's connection can see, so it cannot fail open on one that cannot see the proposal
 * (fix round 1, item 2). Readiness has one definition too: `witan_proposal_ready` (migration 0041).
 */
export async function qualifyingStewards(db: Db, versionId: string, recordedScopeId: string): Promise<string[]> {
  const { rows } = await db.query<{ h: string }>("select witan_declass_qualifying as h from witan_declass_qualifying($1, $2)", [versionId, recordedScopeId]);
  return rows.map((r) => r.h);
}

/** A declassification request offered to a person (REQ-SEC-037): IDs only. `id` is the reference of the page; the version and the proposal reference are never on a URL. */
export interface OfferedRequest {
  id: string;
  versionId: string;
  recordedScopeId: string;
  targetScopeId: string;
  proposalRef: string;
}

/**
 * The requests this person may confirm now: required, proposal open and pending, no pending source of another writer, and the person among the qualifying
 * stewards of that recorded scope. The person must be the one of the connection (`witan.person`); for any other the function answers nothing. Read live
 * every time, never kept (REQ-SEC-030).
 */
export async function offeredTo(db: Db, handle: string): Promise<OfferedRequest[]> {
  const { rows } = await db.query<{ id: string; version_id: string; recorded_scope_id: string; target_scope_id: string; proposal_ref: string }>(
    "select id, version_id, recorded_scope_id, target_scope_id, proposal_ref from witan_declass_offered($1)",
    [handle],
  );
  return rows.map((r) => ({ id: r.id, versionId: r.version_id, recordedScopeId: r.recorded_scope_id, targetScopeId: r.target_scope_id, proposalRef: r.proposal_ref }));
}

/**
 * Whether the person of this connection, offered the requirement for `recordedScopeId` of proposal `versionId`, is the writer of that proposal (REQ-WRT-014):
 * the source steward cannot read the version row, so the database answers, and only for a person who may confirm it now.
 */
export async function isOwnProposal(db: Db, versionId: string, recordedScopeId: string): Promise<boolean> {
  const { rows } = await db.query<{ own: boolean }>("select witan_declass_self($1, $2) as own", [versionId, recordedScopeId]);
  return rows[0]?.own === true;
}
