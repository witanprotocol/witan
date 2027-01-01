// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The REQ-SEC-048 table for the admin page, as one closed map, and the difference rule for grant saves. No handler decides freshness by itself, and no form
// field says whether a change widens: the server decides from the stored state at the bound generation and what the request asks for.
import type { FormKind, GrantCell, GrantSelector } from "./api.js";

/** The admin actions the table names: every form kind, plus the two that change no audited state. */
export type FreshnessKind = FormKind | "alert.seen" | "audit.check";

/**
 * fresh                  the freshness window is required
 * not_fresh              it is not (incident response stays fast, and a held session may do these)
 * fresh_if_target_admin  required when the target account is an admin of the org at the time of the action (REQ-SEC-048 table, second row)
 * diff                   required when the save widens anything, decided by `grantDiffWidens` (REQ-SEC-048, last paragraph)
 */
export type FreshnessRule = "fresh" | "not_fresh" | "fresh_if_target_admin" | "diff";

export const FRESHNESS: Readonly<Record<FreshnessKind, FreshnessRule>> = {
  "account.create": "fresh",
  "account.setup_code": "fresh",
  "account.setup_code_cancel": "not_fresh",
  "account.disable": "fresh_if_target_admin",
  "account.enable": "fresh",
  // Granting or removing the admin role (one's own included) and creating or removing a steward role: all required (first and second rows).
  "account.roles": "fresh",
  // Setting, changing and removing it (REQ-PRIN-026 item 2).
  "account.display_name": "fresh",
  "account.sessions_revoke": "fresh_if_target_admin",
  "account.password_reenable": "fresh",
  "account.reset": "fresh",
  "group.create": "fresh",
  "group.rename": "fresh",
  "group.delete": "fresh",
  "group.member_add": "fresh",
  "group.member_remove": "not_fresh",
  "scope.create": "fresh",
  "scope.rename": "fresh",
  "scope.describe": "fresh",
  "scope.map": "fresh",
  "scope.unmap": "not_fresh",
  "steward.add": "fresh",
  "steward.remove": "fresh",
  "agent.approve": "fresh",
  "agent.grants": "diff",
  "agent.give_again": "fresh",
  "agent.block": "not_fresh",
  "agent.unblock": "fresh",
  "setting.window": "fresh",
  "setting.org_name": "fresh",
  "key.rotate": "fresh",
  "key.revoke": "fresh",
  "alert.seen": "not_fresh",
  "audit.check": "not_fresh",
};

/** Whether the action needs the freshness window. `widens` is the server's own diff (`grantDiffWidens`), never a value from the form. */
export function needsFresh(kind: FreshnessKind, target: { isAdmin: boolean; widens?: boolean }): boolean {
  switch (FRESHNESS[kind]) {
    case "fresh":
      return true;
    case "not_fresh":
      return false;
    case "fresh_if_target_admin":
      return target.isAdmin;
    case "diff":
      // Fail closed: a caller that did not compute the diff needs the window.
      return target.widens ?? true;
  }
}

const selectorKey = (s: GrantSelector): string => (s.kind === "scope" ? `scope:${s.scopeId}` : s.kind);
const cellKey = (c: Pick<GrantCell, "selector" | "action">): string => `${selectorKey(c.selector)}|${c.action}`;

/**
 * True when going from `stored` (the grants at the bound generation) to `wanted` adds an allow, removes a deny, or turns a deny into an allow
 * (REQ-SEC-048: "granting or widening an agent grant, removing a deny grant"). Removing an allow and adding a deny narrow.
 */
export function grantDiffWidens(stored: readonly GrantCell[], wanted: readonly GrantCell[]): boolean {
  const before = new Map(stored.map((c) => [cellKey(c), c.effect]));
  const after = new Map(wanted.map((c) => [cellKey(c), c.effect]));
  for (const [key, effect] of after) if (effect === "allow" && before.get(key) !== "allow") return true;
  for (const [key, effect] of before) if (effect === "deny" && after.get(key) !== "deny") return true;
  return false;
}
