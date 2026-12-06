// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Transition specs for the Task 1 tests: propose (T2-like), approve (T3-like) and reject, as plain item-store updates on the locked row. The real ones
// land with Tasks 8, 10 and 15; these exercise `transitionVersion` alone.
import type { TransitionSpec } from "../../src/items/transition.js";

export const proposeSpec = (versionId: string, targetScopeId: string, targetKind: "group" | "org" = "group"): TransitionSpec => ({
  versionId,
  decide: async (_tx, row) =>
    row.status === "private" ? { status: "pending", scopeKind: "private", scopeId: row.scopeId, writerHandle: row.writerHandle, targetScopeId } : null,
  apply: async (tx) => {
    await tx.query("update item_versions set status = 'pending', target_scope_id = $2, target_scope_kind = $3 where id = $1", [versionId, targetScopeId, targetKind]);
  },
});

export const approveSpec = (versionId: string): TransitionSpec => ({
  versionId,
  decide: async (tx, row) => {
    if (row.status !== "pending" || row.targetScopeId === null) return null;
    const kind = (await tx.query<{ kind: string }>("select kind from scopes where id = $1", [row.targetScopeId])).rows[0]?.kind ?? "group";
    return { status: "published", scopeKind: kind, scopeId: row.targetScopeId, writerHandle: row.writerHandle, targetScopeId: null };
  },
  apply: async (tx, _row, to) => {
    await tx.query(
      `update item_versions set status = 'published', scope_id = $2, scope_kind = $3, target_scope_id = null, target_scope_kind = null, trust_level = 'reviewed',
              version_number = 1, approver_handle = 'ph_approver', approved_at = now() where id = $1`,
      [versionId, to.scopeId, to.scopeKind],
    );
  },
});

export const rejectSpec = (versionId: string): TransitionSpec => ({
  versionId,
  decide: async (_tx, row) =>
    row.status === "pending" ? { status: "private", scopeKind: "private", scopeId: row.scopeId, writerHandle: row.writerHandle, targetScopeId: null } : null,
  apply: async (tx) => {
    await tx.query("update item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = $1", [versionId]);
  },
});

export function specFor(op: string, versionId: string, arg: string): TransitionSpec {
  if (op === "propose") return proposeSpec(versionId, arg);
  if (op === "approve") return approveSpec(versionId);
  if (op === "reject") return rejectSpec(versionId);
  throw new Error(`unknown op ${op}`);
}
