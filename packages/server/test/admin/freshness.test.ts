// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Pins the REQ-SEC-048 table of the admin page row by row, and the difference rule for a grant save (plan Task 2).
import { describe, expect, it } from "vitest";
import { FORM_KINDS, type GrantCell } from "../../src/admin/api.js";
import { FRESHNESS, grantDiffWidens, needsFresh, type FreshnessKind } from "../../src/admin/freshness.js";

const member = { isAdmin: false };
const admin = { isAdmin: true };

describe("the REQ-SEC-048 table", () => {
  const rows: Array<[string, FreshnessKind, boolean, boolean]> = [
    // [the table's words, kind, against a member, against an admin]
    ["creating an account: fresh", "account.create", true, true],
    ["issuing a new setup code: fresh", "account.setup_code", true, true],
    ["cancelling a setup code: not fresh", "account.setup_code_cancel", false, false],
    ["enabling an account: fresh", "account.enable", true, true],
    ["disabling a member: not fresh; disabling an admin: fresh", "account.disable", false, true],
    ["granting or removing the admin role, one's own included: fresh", "account.roles", true, true],
    ["setting, changing or removing a display name: fresh", "account.display_name", true, true],
    ["revoking the sessions of a member: not fresh; of an admin: fresh", "account.sessions_revoke", false, true],
    ["re-enabling password sign-in: fresh", "account.password_reenable", true, true],
    ["an admin reset: fresh", "account.reset", true, true],
    ["creating a group: fresh", "group.create", true, true],
    ["renaming a group: fresh", "group.rename", true, true],
    ["deleting a group: fresh", "group.delete", true, true],
    ["adding a member to a group: fresh", "group.member_add", true, true],
    ["removing a member from a group: not fresh", "group.member_remove", false, false],
    ["creating a scope: fresh", "scope.create", true, true],
    ["renaming a scope or the org scope: fresh", "scope.rename", true, true],
    ["changing a scope's description: fresh", "scope.describe", true, true],
    ["adding a group mapping: fresh", "scope.map", true, true],
    ["removing a group mapping: not fresh", "scope.unmap", false, false],
    ["creating a steward role, also of self: fresh", "steward.add", true, true],
    ["removing a steward role, also of self: fresh", "steward.remove", true, true],
    ["approving an agent: fresh", "agent.approve", true, true],
    ["giving again a removed grant: fresh", "agent.give_again", true, true],
    ["blocking an agent: not fresh", "agent.block", false, false],
    ["unblocking an agent: fresh", "agent.unblock", true, true],
    ["changing the observation window: fresh", "setting.window", true, true],
    ["renaming the org: fresh", "setting.org_name", true, true],
    ["rotating a signing key: fresh", "key.rotate", true, true],
    ["revoking a signing key: fresh", "key.revoke", true, true],
    ["marking an alert seen: not fresh (and not audited)", "alert.seen", false, false],
    ["checking the audit log: not fresh", "audit.check", false, false],
  ];

  it.each(rows)("%s", (_words, kind, vsMember, vsAdmin) => {
    expect(needsFresh(kind, member)).toBe(vsMember);
    expect(needsFresh(kind, admin)).toBe(vsAdmin);
  });

  it("covers every form kind and nothing else, and a grant save follows the server's diff, failing closed without one", () => {
    expect(Object.keys(FRESHNESS).sort()).toEqual([...FORM_KINDS, "alert.seen", "audit.check"].sort());
    expect(new Set([...rows.map((r) => r[1]), "agent.grants"])).toEqual(new Set(Object.keys(FRESHNESS)));
    expect(needsFresh("agent.grants", { isAdmin: false, widens: true })).toBe(true);
    expect(needsFresh("agent.grants", { isAdmin: false, widens: false })).toBe(false);
    expect(needsFresh("agent.grants", { isAdmin: false })).toBe(true);
  });
});

describe("grantDiffWidens", () => {
  const cell = (effect: "allow" | "deny", action: GrantCell["action"] = "read", scopeId = "sc_a"): GrantCell =>
    ({ selector: { kind: "scope", scopeId }, action, effect }) as GrantCell;

  it.each<[string, GrantCell[], GrantCell[], boolean]>([
    ["an added allow widens", [], [cell("allow")], true],
    ["an allow on another scope widens", [cell("allow")], [cell("allow"), cell("allow", "read", "sc_b")], true],
    ["an allow of another action widens", [cell("allow")], [cell("allow"), cell("allow", "write_private")], true],
    ["a removed deny widens", [cell("deny")], [], true],
    ["a deny turned into an allow widens", [cell("deny")], [cell("allow")], true],
    ["a removed allow narrows", [cell("allow")], [], false],
    ["an added deny narrows", [], [cell("deny")], false],
    ["an allow turned into a deny narrows", [cell("allow")], [cell("deny")], false],
    ["no change does not widen", [cell("allow"), cell("deny", "delete")], [cell("deny", "delete"), cell("allow")], false],
    ["a mixed save that narrows one cell and widens another widens", [cell("allow"), cell("deny", "delete")], [cell("allow", "delete")], true],
  ])("%s", (_words, stored, wanted, widens) => {
    expect(grantDiffWidens(stored, wanted)).toBe(widens);
  });
});
