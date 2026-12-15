// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The starting value of a cell of the approval form (REQ-AUTHZ-044 item 6, decisions #327 and #331). One function, used by the page to show a cell and by the
// approval to read what a submitted value means, so the two cannot drift apart.
import type { GrantAction, GrantCell, GrantSelector } from "./api.js";

/** The new-agent defaults (REQ-AUTHZ-012): the cells on `private` that an approval stores as allow, and that the form starts at allow (the prefill). */
export const DEFAULT_ACTIONS: readonly GrantAction[] = ["read", "write_private", "delete"];

export const isDefaultCell = (c: { selector: GrantSelector; action: GrantAction }): boolean => c.selector.kind === "private" && DEFAULT_ACTIONS.includes(c.action);

export const sameSelector = (a: GrantSelector, b: GrantSelector): boolean => a.kind === b.kind && (a.kind !== "scope" || (b.kind === "scope" && a.scopeId === b.scopeId));

/**
 * The value a cell starts at in the approval form of an entry. A stored grant gives its own effect and is never replaced by the prefill (item 6.2). Without
 * one, a cell of the defaults starts at allow, unless an earlier grant offered again for it is a deny, when it starts at not set; every other cell starts at not
 * set. Only an entry with status `new` is prefilled: the form that changes the grants of an approved or blocked entry shows only what is stored (item 6.5).
 */
export function startingEffect(
  d: { status: "new" | "approved" | "blocked"; grants: readonly GrantCell[]; earlierGrants: readonly GrantCell[] },
  selector: GrantSelector,
  action: GrantAction,
): GrantCell["effect"] | "unset" {
  const at = (g: GrantCell): boolean => g.action === action && sameSelector(g.selector, selector);
  // Rows of both effects on one cell (an older release, or storage) resolve deny first, as the PDP does, here and in the approval alike.
  const stored = d.grants.filter(at);
  if (stored.length > 0) return stored.some((g) => g.effect === "deny") ? "deny" : "allow";
  if (d.status !== "new" || !isDefaultCell({ selector, action })) return "unset";
  return d.earlierGrants.some((g) => at(g) && g.effect === "deny") ? "unset" : "allow";
}

/**
 * What the starting values of an approval form come from, as a sorted list: the stored grants and the earlier grants offered, each by its cell and effect. A
 * step-up draft that keeps only the cells that differ from their starting value is bound to it, and is shown again only while it is unchanged (REQ-ADM-005 item 6).
 */
export function startBasis(d: { grants: readonly GrantCell[]; earlierGrants: readonly GrantCell[] }): string[] {
  const id = (c: GrantCell): string => `${c.selector.kind}:${c.selector.kind === "scope" ? c.selector.scopeId : ""}|${c.action}|${c.effect}`;
  return [...new Set([...d.grants.map((g) => `stored|${id(g)}`), ...d.earlierGrants.map((g) => `earlier|${id(g)}`)])].sort();
}
