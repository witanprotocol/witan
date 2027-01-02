// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The only producer of a `WireItem` (REQ-ITEM-001, 013, 014, 021, REQ-RET-006, 007, REQ-PROV-009, 013, 014). It is a pure function of data that a
// permitted read already produced: the opened body, the version's plaintext columns, and the set of versions the caller may see (computed by the
// enforcement point). It has no database, no keys and no way to open anything, and its `body` is an `ItemBody`, which the branded text that only
// the search projection rebuild handles cannot be passed as.
import type { ItemBody } from "../items/sealing.js";
import type { Successor, VersionMeta } from "../items/store.js";

export interface WirePrincipal {
  id: string;
  type: "user";
  /** From the person's sealed record (REQ-PRIN-026, REQ-PROV-009); filled by `withNames`, absent when there is none or the record does not open. */
  display_name?: string;
}
export interface WireScope {
  id: string;
  type: "private" | "group" | "org";
  name: string;
}
export type WireCitation = { type: "item"; item_id: string } | { type: "external"; uri: string; title?: string; accessed_at?: string };

export interface WireItem {
  id: string;
  org_id: string;
  version?: number;
  supersedes?: string;
  superseded_by?: string;
  status: "private" | "pending" | "published" | "superseded";
  scope: WireScope;
  target_scope?: WireScope;
  title: string;
  content: string;
  label?: { name: string; rank?: number };
  agent_written: boolean;
  trust_level: "unreviewed" | "reviewed";
  provenance: {
    writer: WirePrincipal;
    agent: { client_id: string; name?: string; assurance: "A1" | "A2" | "A3" | "A4" } | null;
    created_at: string;
    approver?: WirePrincipal;
    approved_at?: string;
    /** REQ-WRT-014 item 3: present, and `true`, only when the approver is the writer. Derived here, never stored. */
    self_approved?: true;
    superseded_at?: string;
    sources: WireCitation[];
    observed_sources?: Array<{ type: "item"; item_id: string }>;
  };
}

/** The states a tool result may carry; withheld and erased versions are never returned (REQ-ERA-004, REQ-WRT-060). */
export const WIRE_STATUSES: ReadonlySet<string> = new Set(["private", "pending", "published", "superseded"]);

export interface WireInput {
  meta: VersionMeta;
  body: ItemBody;
  /** The person the result is for. */
  viewer: string;
  /** The places that person is in now. A `pending` version names no other target scope (REQ-ITEM-013). */
  memberScopes: ReadonlySet<string>;
  /** Opened names of the group and org scopes this item refers to; a name that failed to open is `undefined` (an integrity failure). */
  scopeNames: ReadonlyMap<string, string | undefined>;
  /** The versions the caller may see now, as the enforcement point decided; every version a link points at is looked up here (REQ-RET-007). */
  visible: ReadonlySet<string>;
  /** Declared item citations of the version, by position. */
  declared: ReadonlyArray<{ position: number; citedVersionId: string }>;
  /** The version's recorded observed sources (direct rows; never a chain row). */
  observed: readonly string[];
  /** Versions that name this one as their predecessor. */
  successors: readonly Successor[];
  /** The deployment's labels, for the rank of the version's label (REQ-ITEM-031). */
  labels: ReadonlyArray<{ name: string; rank: number }>;
}

/** Code point order, as `COLLATE "C"` gives on UTF-8 data and as REQ-PROV-014 requires (never the runtime's locale order). */
export const byCodePoints = (a: string, b: string): number => {
  const x = [...a];
  const y = [...b];
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = (x[i] as string).codePointAt(0)! - (y[i] as string).codePointAt(0)!;
    if (d !== 0) return d;
  }
  return x.length - y.length;
};

function scopeRef(id: string, kind: "private" | "group" | "org", names: WireInput["scopeNames"]): WireScope | null {
  if (kind === "private") return { id, type: "private", name: "Private" };
  const name = names.get(id);
  return name === undefined ? null : { id, type: kind, name };
}

/**
 * Did this successor replace the version (REQ-ITEM-021)? Only a version that is `superseded` was replaced. In a group or org scope the replacement is the
 * correction that was published there: one that waits, was rejected or was withdrawn is named to nobody, its writer included. A private draft has one
 * successor, the version that replaced it when it was written, and it stays that one wherever it goes.
 */
export const replacedBy = (m: Pick<VersionMeta, "status" | "scopeKind" | "scopeId">, s: Pick<Successor, "status" | "scopeId">): boolean =>
  m.status === "superseded" && (m.scopeKind === "private" || (s.scopeId === m.scopeId && (s.status === "published" || s.status === "superseded")));

/**
 * The wire form of one permitted, opened version, or `null` when the version cannot be shown: its status is not a wire status, or the name of a
 * scope it must show failed to open. The caller treats `null` as for any integrity failure of a permitted version (NOT_FOUND for `brain_get`,
 * left out of `brain_search`).
 */
export function toWireItem(i: WireInput): WireItem | null {
  const m = i.meta;
  if (!WIRE_STATUSES.has(m.status)) return null;
  const scope = scopeRef(m.scopeId, m.scopeKind, i.scopeNames);
  if (!scope) return null;
  let targetScope: WireScope | undefined;
  // A pending version is seen only by its writer and by the stewards of its target (row-level security). A steward is a member of it; a writer may have left
  // it since, and is then not told its name (REQ-ITEM-013) until they are a member again.
  if (m.status === "pending" && m.targetScopeId !== null && m.targetScopeKind !== null && i.memberScopes.has(m.targetScopeId)) {
    const t = scopeRef(m.targetScopeId, m.targetScopeKind, i.scopeNames);
    if (!t) return null;
    targetScope = t;
  }

  // Declared citations in the order the writer gave them, item and external interleaved; an item citation the caller may not see is simply absent.
  const itemAt = new Map(i.declared.map((d) => [d.position, d.citedVersionId]));
  const external = new Map(i.body.external.map((e) => [e.position, e]));
  const positions = [...new Set([...itemAt.keys(), ...external.keys()])].sort((a, b) => a - b);
  const sources: WireCitation[] = [];
  for (const p of positions) {
    const cited = itemAt.get(p);
    if (cited !== undefined) {
      if (i.visible.has(cited)) sources.push({ type: "item", item_id: cited });
      continue;
    }
    const e = external.get(p);
    if (e) sources.push({ type: "external", uri: e.uri, ...(e.title !== undefined ? { title: e.title } : {}), ...(e.accessedAt !== undefined ? { accessed_at: e.accessedAt } : {}) });
  }
  const observed = [...new Set(i.observed)]
    .filter((id) => i.visible.has(id))
    .sort(byCodePoints)
    .map((id) => ({ type: "item" as const, item_id: id }));

  const rank = i.body.label === null ? undefined : i.labels.find((l) => l.name === i.body.label)?.rank;
  const label = i.body.label === null ? undefined : { name: i.body.label, ...(rank !== undefined ? { rank } : {}) };
  const successor = i.successors.find((s) => replacedBy(m, s) && i.visible.has(s.id))?.id;
  const agent =
    m.agentClientId !== null && m.agentLevel !== null
      ? { client_id: m.agentClientId, ...(m.agentName !== null ? { name: m.agentName } : {}), assurance: m.agentLevel as "A1" | "A2" | "A3" | "A4" }
      : null;

  return {
    id: m.id,
    org_id: m.orgId,
    ...(m.versionNumber !== null ? { version: m.versionNumber } : {}),
    ...(m.supersedes !== null && i.visible.has(m.supersedes) ? { supersedes: m.supersedes } : {}),
    ...(successor !== undefined ? { superseded_by: successor } : {}),
    status: m.status as WireItem["status"],
    scope,
    ...(targetScope ? { target_scope: targetScope } : {}),
    title: i.body.title,
    content: i.body.content,
    ...(label ? { label } : {}),
    agent_written: m.agentWritten,
    trust_level: m.trustLevel,
    provenance: {
      // The handle only: `withNames` adds the display name once the request has given its connection back. Never the account name (REQ-PROV-009, ruling #129).
      writer: { id: m.writerHandle, type: "user" },
      agent,
      created_at: m.createdAt.toISOString(),
      ...(m.approverHandle !== null && m.approvedAt !== null
        ? {
            approver: { id: m.approverHandle, type: "user" as const },
            approved_at: m.approvedAt.toISOString(),
            // Derived at read, never stored; the schema makes it depend on `approver`, so the same guard (REQ-WRT-014 item 3).
            ...(m.approverHandle === m.writerHandle ? { self_approved: true as const } : {}),
          }
        : {}),
      ...(m.supersededAt !== null ? { superseded_at: m.supersededAt.toISOString() } : {}),
      sources,
      ...(observed.length > 0 ? { observed_sources: observed } : {}),
    },
  };
}

/** Every version a wire item links to: its declared citations, observed sources, predecessor and successors. The tool checks all of them in one pass. */
export function linkedVersionIds(meta: VersionMeta, links: { declared: ReadonlyArray<{ citedVersionId: string }>; observed: readonly string[]; successors: readonly Successor[] }): string[] {
  return [...new Set([...links.declared.map((d) => d.citedVersionId), ...links.observed, ...links.successors.filter((s) => replacedBy(meta, s)).map((s) => s.id), ...(meta.supersedes !== null ? [meta.supersedes] : [])])];
}
