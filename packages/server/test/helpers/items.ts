// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Seeds sealed item versions through the same sealing code the server uses, on the owner pool, for the Task 5 and later tests.
import type { Pool } from "pg";
import { issuePermit, type Permit, type VersionRef } from "../../src/authz/permit.js";
import type { Clock } from "../../src/clock.js";
import type { KeyService } from "../../src/crypto/key-service.js";
import { ID_PREFIXES, mintId } from "../../src/ids.js";
import { makeIntegrityReporter } from "../../src/items/integrity.js";
import { sealVersion, type ItemBody, type OpenContext } from "../../src/items/sealing.js";
import { ReadAudit, type ReadAuditSink } from "../../src/items/read-audit.js";
import { loadSealedRows } from "../../src/items/store.js";
import type { KeyringStore } from "../../src/keyring/store.js";

export interface SeedOptions {
  orgId: string;
  scopeId: string;
  scopeKind: "private" | "group" | "org";
  status: "private" | "pending" | "published" | "superseded" | "withheld";
  writer: string;
  body?: Partial<ItemBody>;
  targetScopeId?: string;
  targetScopeKind?: "group" | "org";
  versionNumber?: number;
  /** The agent snapshot of the version; null for a human who wrote in the interface. Default: `ag-all`, A3, "Test agent". */
  agent?: { clientId: string; level: string; name: string | null } | null;
  supersedes?: string;
  /** The approver handle of a shared version. Default: a fixed handle. */
  approver?: string;
}

export interface Seeded {
  id: string;
  itemId: string;
  dekId: string;
  ref: VersionRef;
  body: ItemBody;
}

export const bodyOf = (over: Partial<ItemBody> = {}): ItemBody => ({
  title: "Quarterly plan",
  content: "The confidential plan for the third quarter.",
  label: null,
  external: [],
  ...over,
});

/** Seals a body under the real key hierarchy and inserts the version row (owner pool, so no row-level security in the way). */
export async function seedVersion(k: { keys: KeyService; ring: KeyringStore; pool: Pool }, o: SeedOptions): Promise<Seeded> {
  const id = mintId(ID_PREFIXES.version);
  const itemId = mintId(ID_PREFIXES.item);
  const body = bodyOf(o.body);
  const sealed = await sealVersion(k.keys, k.ring, {
    versionId: id,
    orgId: o.orgId,
    scopeId: o.scopeId,
    scopeKind: o.scopeKind,
    targetScopeId: o.targetScopeId ?? null,
    writerHandle: o.writer,
    status: o.status,
    body,
  });
  // A version in a group or org scope is reviewed and carries its approver (REQ-ITEM-043, REQ-WRT-013); a private-scope version is unreviewed.
  const shared = o.scopeKind !== "private";
  const agent = o.agent === undefined ? { clientId: "ag-all", level: "A3", name: "Test agent" } : o.agent;
  await k.pool.query(
    `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, target_scope_id, target_scope_kind, writer_handle, agent_client_id,
                                agent_level, agent_name, agent_written, trust_level, version_number, supersedes, approver_handle, approved_at, dek_id, body)
     values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, true, $13, $14, $15, $16, $17, $18, $19)`,
    [
      id, itemId, o.orgId, o.scopeId, o.scopeKind, o.status, o.targetScopeId ?? null, o.targetScopeKind ?? null, o.writer,
      agent?.clientId ?? null, agent?.level ?? null, agent?.name ?? null,
      shared ? "reviewed" : "unreviewed", o.versionNumber ?? null, o.supersedes ?? null,
      shared && (o.status === "published" || o.status === "superseded") ? (o.approver ?? "ph_approver") : null,
      shared && (o.status === "published" || o.status === "superseded") ? new Date("2026-12-01T09:00:00Z") : null,
      sealed.dekId, sealed.sealedBody,
    ],
  );
  const ref: VersionRef = { id, scopeId: o.scopeId, status: o.status, writerHandle: o.writer, targetScopeId: o.targetScopeId ?? null };
  return { id, itemId, dekId: sealed.dekId, ref, body };
}

export const permitFor = (ref: VersionRef, person: string, agent = "agent-x"): Permit => issuePermit(ref, { personHandle: person, agentClientId: agent });

/** A read audit that keeps nothing, for tests of the layers below and above it (the read audit has its own tests). */
export const noReadAudit: ReadAuditSink = { write: async () => undefined };

/** An open context over the owner pool for the sealed rows, with the integrity reporter on `app`. */
export function openContext(k: { keys: KeyService; ring: KeyringStore; pool: Pool; app: Pool; clock: Clock }): OpenContext {
  return {
    keys: k.keys,
    ring: k.ring,
    audit: new ReadAudit(noReadAudit, { person: "", agent: null, session: "" }),
    loadRows: (ids) => loadSealedRows(k.pool, ids),
    report: makeIntegrityReporter({ pool: k.app, ring: k.ring, clock: k.clock }),
  };
}
