// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Which wrap of a data key belongs to a version in a given committed state, and the values its AAD binds (REQ-CRYPT-122, 127). Pure: the state comes
// from the item-store row, never from the keyring. Used to seal, to open, to select among coexisting wraps and by the stale-wrap sweep.

/** The columns of an item row that decide its wrap. `scopeKind` is the type of the scope from the server's own scope records (the row's foreign key). */
export interface WrapState {
  status: string;
  scopeKind: string;
  scopeId: string;
  writerHandle: string;
  targetScopeId: string | null;
}

export type StatusClass = "private" | "pending";

/** The values a wrap carries next to its bytes. `null` where the wrapping kind binds nothing. */
export interface WrapValues {
  writerHandle: string | null;
  scopeId: string;
  statusClass: StatusClass | null;
  targetScopeId: string | null;
}

export type WrapSpec = { kind: "person" | "shared"; values: WrapValues };

/**
 * The person wrapping subkey for a version in a private scope (`private`, `pending`, or a superseded private draft); the shared key for a version in
 * a group or org scope (`published`, `superseded`, `withheld`). Any other combination, a pending version without its target included, is `null`:
 * the caller treats it as an integrity failure (REQ-CRYPT-122). The target scope is bound only for status class `pending`.
 */
export function wrapSpecOf(s: WrapState): WrapSpec | null {
  if (s.scopeKind === "private") {
    if (s.status === "private" || s.status === "superseded") {
      return { kind: "person", values: { writerHandle: s.writerHandle, scopeId: s.scopeId, statusClass: "private", targetScopeId: null } };
    }
    if (s.status === "pending" && s.targetScopeId !== null) {
      return { kind: "person", values: { writerHandle: s.writerHandle, scopeId: s.scopeId, statusClass: "pending", targetScopeId: s.targetScopeId } };
    }
    return null;
  }
  if ((s.scopeKind === "group" || s.scopeKind === "org") && (s.status === "published" || s.status === "superseded" || s.status === "withheld")) {
    return { kind: "shared", values: { writerHandle: null, scopeId: s.scopeId, statusClass: null, targetScopeId: null } };
  }
  return null;
}

export const sameValues = (a: WrapValues, b: WrapValues): boolean =>
  a.writerHandle === b.writerHandle && a.scopeId === b.scopeId && a.statusClass === b.statusClass && a.targetScopeId === b.targetScopeId;
