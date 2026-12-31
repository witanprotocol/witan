// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The item store's queries. The only module that reads the item tables (Task 5 and 6 add the version queries).
import { randomUUID } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import type { KeyService } from "../crypto/key-service.js";
import { ID_PREFIXES, mintId } from "../ids.js";
import type { SourceKind } from "./provenance.js";
import { assertScopeNameAllowed } from "./scope-names.js";
import { sealGroupName, sealScopeDescription, sealScopeName } from "./sealing.js";

type Db = Pick<Pool | PoolClient, "query">;

/** The org scope of an org, created if absent. Exactly one exists (a unique index), so a race returns the same row. */
export async function ensureOrgScope(db: Db, orgId: string): Promise<string> {
  await db.query("insert into scopes (id, org_id, kind) values ($1, $2, 'org') on conflict do nothing", [mintId(ID_PREFIXES.scope), orgId]);
  const { rows } = await db.query<{ id: string }>("select id from scopes where org_id = $1 and kind = 'org'", [orgId]);
  const id = rows[0]?.id;
  if (!id) throw new Error("org scope missing");
  return id;
}

/** A person's private scope, created on first need. The name is never stored: it is the fixed string `Private`. */
export async function ensurePrivateScope(db: Db, orgId: string, ownerHandle: string): Promise<string> {
  await db.query("insert into scopes (id, org_id, kind, owner_handle) values ($1, $2, 'private', $3) on conflict do nothing", [
    mintId(ID_PREFIXES.scope),
    orgId,
    ownerHandle,
  ]);
  const { rows } = await db.query<{ id: string }>("select id from scopes where owner_handle = $1", [ownerHandle]);
  const id = rows[0]?.id;
  if (!id) throw new Error("private scope missing");
  return id;
}

/**
 * Creates a group scope with a sealed name and an optional sealed description, mapped to directory groups. The reserved-name check runs on the plaintext
 * in memory (REQ-ITEM-014). The admin page's scope creation and the test seam's seeding both create a scope here (plan Task 23).
 */
export async function createGroupScope(db: Db, keys: KeyService, a: { orgId: string; name: string; description?: string | null; groupIds: string[] }): Promise<string> {
  assertScopeNameAllowed(a.name);
  const id = mintId(ID_PREFIXES.scope);
  const description = a.description ?? null;
  await db.query("insert into scopes (id, org_id, kind, sealed_name, sealed_description) values ($1, $2, 'group', $3, $4)", [
    id,
    a.orgId,
    sealScopeName(keys, id, a.name),
    description === null ? null : sealScopeDescription(keys, id, description),
  ]);
  for (const g of a.groupIds) await db.query("insert into scope_groups (scope_id, group_id) values ($1, $2)", [id, g]);
  return id;
}

/**
 * Creates a group with its sealed name (REQ-CRYPT-124) and returns its ID. The caller checks the name and its uniqueness under the names lock. The admin
 * page's group creation and the test seam's seeding both create a group here (plan Task 23).
 */
export async function createGroupRow(db: Db, keys: KeyService, name: string): Promise<string> {
  const id = randomUUID();
  await db.query("insert into groups (id, sealed_name) values ($1, $2)", [id, sealGroupName(keys, id, name)]);
  return id;
}

/** What opening a version needs from its row: the class M values its AAD binds, the data key ID and the sealed body (REQ-CRYPT-122). */
export interface SealedRow {
  id: string;
  orgId: string;
  scopeId: string;
  /** The type of the scope (the row's own foreign key to the scope records): with the status it decides the wrapping kind (REQ-CRYPT-122). */
  scopeKind: string;
  status: string;
  writerHandle: string;
  /** Only a `pending` version has one; the wrap of a pending version binds it (REQ-CRYPT-127). */
  targetScopeId: string | null;
  dekId: string;
  body: Buffer;
}

type SealedDbRow = { id: string; org_id: string; scope_id: string; scope_kind: string; status: string; writer_handle: string; target_scope_id: string | null; dek_id: string; body: Buffer };
const SEALED_COLUMNS = "id, org_id, scope_id, scope_kind, status, writer_handle, target_scope_id, dek_id, body";
const toSealed = (r: SealedDbRow): SealedRow => ({
  id: r.id, orgId: r.org_id, scopeId: r.scope_id, scopeKind: r.scope_kind, status: r.status, writerHandle: r.writer_handle, targetScopeId: r.target_scope_id, dekId: r.dek_id, body: r.body,
});

/** The sealed rows of these versions as `db` may see them: on a request's client, row-level security hides what the request may not read. */
export async function loadSealedRows(db: Db, ids: readonly string[]): Promise<SealedRow[]> {
  if (ids.length === 0) return [];
  const { rows } = await db.query<SealedDbRow>(`select ${SEALED_COLUMNS} from item_versions where id = any($1::text[])`, [[...ids]]);
  return rows.map(toSealed);
}

/** The plaintext class M columns of a version that a result is built from (never the sealed body). */
export interface VersionMeta {
  id: string;
  orgId: string;
  scopeId: string;
  scopeKind: "private" | "group" | "org";
  status: string;
  targetScopeId: string | null;
  targetScopeKind: "group" | "org" | null;
  writerHandle: string;
  agentClientId: string | null;
  agentLevel: string | null;
  agentName: string | null;
  agentWritten: boolean;
  trustLevel: "unreviewed" | "reviewed";
  versionNumber: number | null;
  supersedes: string | null;
  supersededAt: Date | null;
  approverHandle: string | null;
  approvedAt: Date | null;
  createdAt: Date;
}

interface MetaRow {
  id: string;
  org_id: string;
  scope_id: string;
  scope_kind: VersionMeta["scopeKind"];
  status: string;
  target_scope_id: string | null;
  target_scope_kind: VersionMeta["targetScopeKind"];
  writer_handle: string;
  agent_client_id: string | null;
  agent_level: string | null;
  agent_name: string | null;
  agent_written: boolean;
  trust_level: VersionMeta["trustLevel"];
  version_number: number | null;
  supersedes: string | null;
  superseded_at: Date | null;
  approver_handle: string | null;
  approved_at: Date | null;
  created_at: Date;
}

/** The metadata of these versions as `db` may see them (a request's client: row-level security hides the rest). Called only with permitted IDs. */
export async function loadVersionMeta(db: Db, ids: readonly string[]): Promise<VersionMeta[]> {
  if (ids.length === 0) return [];
  const { rows } = await db.query<MetaRow>(
    `select id, org_id, scope_id, scope_kind, status, target_scope_id, target_scope_kind, writer_handle, agent_client_id, agent_level, agent_name,
            agent_written, trust_level, version_number, supersedes, superseded_at, approver_handle, approved_at, created_at
       from item_versions where id = any($1::text[])`,
    [[...ids]],
  );
  return rows.map((r) => ({
    id: r.id,
    orgId: r.org_id,
    scopeId: r.scope_id,
    scopeKind: r.scope_kind,
    status: r.status,
    targetScopeId: r.target_scope_id,
    targetScopeKind: r.target_scope_kind,
    writerHandle: r.writer_handle,
    agentClientId: r.agent_client_id,
    agentLevel: r.agent_level,
    agentName: r.agent_name,
    agentWritten: r.agent_written,
    trustLevel: r.trust_level,
    versionNumber: r.version_number,
    supersedes: r.supersedes,
    supersededAt: r.superseded_at,
    approverHandle: r.approver_handle,
    approvedAt: r.approved_at,
    createdAt: r.created_at,
  }));
}

/** A version that names another as its predecessor, with what decides whether it replaced it (REQ-ITEM-021). */
export interface Successor {
  id: string;
  status: string;
  scopeId: string;
}

/** What a result's provenance and links are built from, per version: declared item citations in order, observed sources, and successors. */
export interface VersionLinks {
  declared: Array<{ position: number; citedVersionId: string }>;
  /** Direct `observed` rows only: never a `chain` or `request` row (REQ-PROV-007), never `declared` (those are `sources`), and never read through the write-time source-rows function (I-T5-1). */
  observed: string[];
  successors: Successor[];
}

export async function loadVersionLinks(db: Db, ids: readonly string[]): Promise<Map<string, VersionLinks>> {
  const out = new Map<string, VersionLinks>(ids.map((id) => [id, { declared: [], observed: [], successors: [] }]));
  if (ids.length === 0) return out;
  const list = [...ids];
  // One after the other: they share the request's one client.
  const cites = await db.query<{ version_id: string; position: number; cited_version_id: string }>(
    "select version_id, position, cited_version_id from version_citations where version_id = any($1::text[]) and kind = 'item' order by version_id, position",
    [list],
  );
  for (const r of cites.rows) out.get(r.version_id)?.declared.push({ position: r.position, citedVersionId: r.cited_version_id });
  const seen = await db.query<{ version_id: string; source_version_id: string }>(
    "select version_id, source_version_id from version_sources where version_id = any($1::text[]) and kind = 'observed' and via_version_id is null",
    [list],
  );
  for (const r of seen.rows) out.get(r.version_id)?.observed.push(r.source_version_id);
  const next = await db.query<{ id: string; supersedes: string; status: string; scope_id: string }>("select id, supersedes, status, scope_id from item_versions where supersedes = any($1::text[]) order by id", [list]);
  for (const r of next.rows) out.get(r.supersedes)?.successors.push({ id: r.id, status: r.status, scopeId: r.scope_id });
  return out;
}

/**
 * The scope and status of the version that this version of the caller's own corrects, as they are now (through the owner's function: the predecessor may be hidden).
 * Null when it corrects none; `unknown` when it names one that cannot be found.
 */
export async function predecessorScope(db: Db, versionId: string): Promise<{ id: string; kind: string; status: string } | null | "unknown"> {
  const { rows } = await db.query<{ supersedes: string | null; scope_id: string | null; scope_kind: string | null; status: string | null }>(
    "select v.supersedes, p.scope_id, p.scope_kind, p.status from item_versions v left join witan_predecessor_scope(v.id) p on true where v.id = $1",
    [versionId],
  );
  const r = rows[0];
  if (!r) return "unknown";
  if (r.supersedes === null) return null;
  return r.scope_id === null || r.scope_kind === null || r.status === null ? "unknown" : { id: r.scope_id, kind: r.scope_kind, status: r.status };
}

/**
 * The next page of versions eligible for search (REQ-CRYPT-126), after `afterId` in ID order, as the rebuild's `witan_indexer` connection sees them.
 * Same eligibility as `search.indexable_count()`; there is no request here, so no access decision.
 */
export async function scanSealedRows(db: Db, afterId: string, limit: number): Promise<SealedRow[]> {
  const { rows } = await db.query<SealedDbRow>(
    `select ${SEALED_COLUMNS} from item_versions where status in ('private', 'pending', 'published') and id > $1 order by id limit $2`,
    [afterId, limit],
  );
  return rows.map(toSealed);
}

/**
 * The agent facts a version records at write time (REQ-PROV-002, 013, REQ-ITEM-020): its assurance level and display name, as the registry holds them now.
 * The name is a pre-registered client's, else the kept `client_name` of its metadata document (REQ-PRIN-034); null when the registry holds none.
 */
export async function agentSnapshot(db: Db, clientId: string): Promise<{ level: string; name: string | null } | null> {
  const { rows } = await db.query<{ level: string; name: string | null }>(
    "select a.level, coalesce(c.client_name, a.client_name) as name from agents a left join oauth_clients c on c.client_id = a.client_id where a.client_id = $1",
    [clientId],
  );
  return rows[0] ?? null;
}

export interface NewVersionRow {
  id: string;
  itemId: string;
  orgId: string;
  scopeId: string;
  scopeKind: "private" | "group" | "org";
  status: "private" | "pending";
  targetScopeId: string | null;
  targetScopeKind: "group" | "org" | null;
  /** The version this one corrects, or null. */
  supersedes: string | null;
  writerHandle: string;
  agentClientId: string;
  agentLevel: string;
  agentName: string | null;
  createdAt: Date;
  dekId: string;
  body: Buffer;
}

/** The write path inserts private and pending versions only; no `returning`, because the request may not be allowed to read the row back. */
export async function insertVersion(db: Db, r: NewVersionRow): Promise<void> {
  await db.query(
    `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, target_scope_id, target_scope_kind, writer_handle,
                                agent_client_id, agent_level, agent_name, agent_written, trust_level, created_at, dek_id, body, supersedes)
     values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, true, 'unreviewed', $13, $14, $15, $16)`,
    [r.id, r.itemId, r.orgId, r.scopeId, r.scopeKind, r.status, r.targetScopeId, r.targetScopeKind, r.writerHandle, r.agentClientId, r.agentLevel, r.agentName, r.createdAt, r.dekId, r.body, r.supersedes],
  );
}

/** Item citations in their declared positions (external citations are inside the sealed body at the same positions). */
export async function insertCitations(db: Db, versionId: string, cites: ReadonlyArray<{ position: number; citedVersionId: string }>): Promise<void> {
  if (cites.length === 0) return;
  await db.query("insert into version_citations (version_id, position, kind, cited_version_id) select $1, p, 'item', c from unnest($2::int[], $3::text[]) as t(p, c)", [
    versionId,
    cites.map((c) => c.position),
    cites.map((c) => c.citedVersionId),
  ]);
}

/** The source snapshot: one row per edge (version, source, via), with no bound on the number of rows (REQ-PROV-012). */
export async function insertSourceRows(
  db: Db,
  versionId: string,
  rows: ReadonlyArray<{ versionId: string; recordedScopeId: string; viaVersionId: string | null; kind: SourceKind }>,
): Promise<void> {
  if (rows.length === 0) return;
  await db.query(
    `insert into version_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind)
     select $1, s, r, v, k from unnest($2::text[], $3::text[], $4::text[], $5::text[]) as t(s, r, v, k)`,
    [versionId, rows.map((r) => r.versionId), rows.map((r) => r.recordedScopeId), rows.map((r) => r.viaVersionId), rows.map((r) => r.kind)],
  );
}

export async function insertEvents(db: Db, versionId: string, events: readonly string[], actor: string, at: Date): Promise<void> {
  await db.query("insert into version_events (version_id, event, actor_handle, at) select $1, e, $3, $4 from unnest($2::text[]) as t(e)", [versionId, [...events], actor, at]);
}

/** One proposal row per T2 write. `computedAt` marks that its declassification requirements were computed with it (Kai PI10): none is ready without it. */
export async function insertProposal(db: Db, versionId: string, writerHandle: string, targetScopeId: string, computedAt: Date): Promise<void> {
  await db.query("insert into proposals (version_id, writer_handle, target_scope_id, requirements_computed_at) values ($1, $2, $3, $4)", [versionId, writerHandle, targetScopeId, computedAt]);
}

/** Sets the org scope's name (setup, or the admin page later). Default `Organisation` when never set. */
export async function setOrgScopeName(db: Db, keys: KeyService, orgId: string, name: string): Promise<void> {
  assertScopeNameAllowed(name);
  const { rows } = await db.query<{ id: string }>("select id from scopes where org_id = $1 and kind = 'org'", [orgId]);
  const id = rows[0]?.id;
  if (!id) throw new Error("org scope missing");
  await db.query("update scopes set sealed_name = $2 where id = $1", [id, sealScopeName(keys, id, name)]);
}
