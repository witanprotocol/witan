// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The typed builders of the slice 3 admin records (plan Task 4): the schema examples are what they build for the same input, and no builder lets a value
// the vocabulary does not allow through.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { GrantAction, GroupId, ScopeId } from "../../src/admin/api.js";
import { adminActions, AuditInputRefused, type AuditActor, type AuditEntry } from "../../src/audit/index.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { validateAuditRecord } from "../helpers/audit-schema.js";

interface Example {
  actor: string;
  action: string;
  refs: Array<{ type: string; id: string; role: string }>;
  attrs: Record<string, string>;
  counts: Record<string, number>;
}
const example = (name: string): Example & Record<string, unknown> =>
  JSON.parse(readFileSync(new URL(`../../../../schemas/examples/${name}`, import.meta.url), "utf8")) as Example & Record<string, unknown>;
const admin = (handle: string): AuditActor => ({ kind: "person", actor: handle, agent: "", session: "page", localShape: "nonempty" }) as unknown as AuditActor;
/** The parts of a record a builder decides, as the export writes them. */
const shape = (e: AuditEntry) => ({ action: e.action, refs: e.refs ?? [], attrs: e.attrs ?? {}, counts: e.counts ?? {} });

describe("the admin record builders", () => {
  it("build the agent.grant example from the same input, the actions sorted and joined with +", () => {
    const ex = example("audit-record.agent-grant.example.json");
    const built = adminActions.agentGrant({
      actor: admin(ex.actor),
      clientId: "https://notes.example.com/oauth/client.json",
      effect: "allow",
      change: "added",
      selector: "scope",
      scope: "scp_2h8k4m6q0x3c9v1n7b5z2t8w4r" as ScopeId,
      actions: ["read", "propose", "read"],
    });
    expect(shape(built)).toEqual({ action: ex.action, refs: ex.refs, attrs: ex.attrs, counts: ex.counts });
    expect(validateAuditRecord(ex).ok).toBe(true);
  });

  it("build the group.member_add example from the same input", () => {
    const ex = example("audit-record.group-member-add.example.json");
    const built = adminActions.groupMemberAdd({ actor: admin(ex.actor), group: "grp_9w4k1n7c3x6m0q8v2b5z7t1r4d" as GroupId, members: ["usr_3t8b1x6n4k9q2c7m0v5w8z3r6d" as PersonHandle] });
    expect(shape(built)).toEqual({ action: ex.action, refs: ex.refs, attrs: ex.attrs, counts: ex.counts });
    expect(validateAuditRecord(ex).ok).toBe(true);
  });

  it("an admin's account creation is role member; a system reset carries its cause and count; the org rename has no reference or attribute", () => {
    const a = admin("usr_a");
    expect(adminActions.accountCreate({ actor: a, subject: "usr_b" as PersonHandle }).attrs).toEqual({ role: "member" });
    expect(adminActions.agentReset({ clientId: "c1", status: "blocked", grantsRemoved: 3 })).toMatchObject({ attrs: { change: "reset", status: "blocked", cause: "metadata_changed" }, counts: { grants_removed: 3 } });
    expect(shape(adminActions.settingOrgName({ actor: a }))).toEqual({ action: "setting.org_name", refs: [], attrs: {}, counts: {} });
    expect(adminActions.accountSetupCodeVoided({ subject: "usr_b" as PersonHandle }).actor.kind).toBe("system");
  });

  it("the signing key builders need a reason, for an admin and the local operator alike", () => {
    const a = admin("usr_a");
    expect(adminActions.signingKeyRotate({ actor: a, retired: "sk_1", reason: "precaution" }).attrs).toEqual({ reason: "precaution" });
    // @ts-expect-error the reason is required
    expect(() => adminActions.signingKeyRotate({ actor: a, retired: "sk_1" })).toThrow(AuditInputRefused);
    // @ts-expect-error the reason is required
    expect(() => adminActions.signingKeyRevoke({ actor: a, revoked: "sk_1", wasCurrent: true, privatePart: "destroyed" })).toThrow(AuditInputRefused);
    // @ts-expect-error the reason is required
    expect(() => adminActions.factorReset({ actor: a, subject: "usr_b" as PersonHandle, factorsRemoved: 1, recoveryCodesRemoved: 0 })).toThrow(AuditInputRefused);
  });

  it("a value over 128 characters, or one with a space, is refused before any SQL", () => {
    const a = admin("usr_a");
    const long = "read".padEnd(130, "x") as GrantAction;
    expect(() => adminActions.agentGrant({ actor: a, clientId: "c1", effect: "allow", change: "added", selector: "org", actions: [long] })).toThrow(AuditInputRefused);
    expect(() => adminActions.agentGrant({ actor: a, clientId: "c1", effect: "allow", change: "added", selector: "org", actions: ["read write" as GrantAction] })).toThrow(AuditInputRefused);
    expect(() => adminActions.groupCreate({ actor: a, group: "x".repeat(2049) as GroupId })).toThrow(AuditInputRefused);
  });
});
