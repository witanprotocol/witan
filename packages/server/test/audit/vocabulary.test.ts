// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { AuditActor } from "../../src/audit/actor.js";
import type { ActorKind, AuditRef } from "../../src/audit/record.js";
import { actions } from "../../src/audit/index.js";
import { ACTIONS, AuditInputRefused, REASONS, VERIFY_REASONS, validateEntry, type AuditEntry } from "../../src/audit/vocabulary.js";

interface SchemaDefs {
  ActionName: { pattern: string };
  AuditRecord: { properties: { detail: { propertyNames: { enum: string[] } }; attrs: { additionalProperties: { pattern: string } } } };
  VerifyResult: { properties: { first_failure: { properties: { reason: { enum: string[] } } } } };
}
const schema = JSON.parse(readFileSync(new URL("../../../../schemas/audit-log.schema.json", import.meta.url), "utf8")) as { $defs: SchemaDefs };

// Actors the way the constructors of actor.ts build them (the brand is a type, so the test casts).
const mk = (kind: ActorKind, actor: string, session: string, localShape: "nonempty" | "empty" = "nonempty"): AuditActor =>
  ({ kind, actor, agent: "", session, localShape }) as unknown as AuditActor;
const person = mk("person", "usr_alice", "page");
const personMcp = { ...person, session: "mcp", agent: "client-1" } as unknown as AuditActor;
const recovery = mk("person", "usr_alice", "recovery");
const system = mk("system", "", "none");
const local = mk("local_operator", "deploy", "none");
const localB = mk("local_operator", "", "none", "empty");
const staff = mk("provider_staff", "staff_7f3a", "none");

const ref = (type: AuditRef["type"], id: string, role = ""): AuditRef => ({ type, id, role });

// REQ-AUD-070 and 071, transcribed: actors, attributes (required and optional), counts and detail keys per action.
const SPEC: Record<string, { actors: ActorKind[]; required: string[]; optional: string[]; counts: string[]; requiredCounts: string[]; detail: string[] }> = {
  "audit.start": { actors: ["system"], required: [], optional: [], counts: [], requiredCounts: [], detail: [] },
  "deployment.upgrade": { actors: ["system"], required: ["step"], optional: [], counts: ["accounts", "groups"], requiredCounts: ["accounts", "groups"], detail: [] },
  "deployment.restore": { actors: ["local_operator"], required: ["backup_time"], optional: [], counts: ["restored_head_seq", "floor_seq_before"], requiredCounts: ["restored_head_seq", "floor_seq_before"], detail: [] },
  "action.failed": { actors: ["person", "local_operator", "provider_staff", "system"], required: ["failed_action"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "version.delete": { actors: ["person"], required: [], optional: [], counts: ["withheld"], requiredCounts: [], detail: [] },
  "version.restore": { actors: ["person"], required: ["status"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "version.rollback": { actors: ["person"], required: ["mode"], optional: ["from", "to"], counts: ["withheld", "erased", "returned", "predecessors_withheld"], requiredCounts: [], detail: [] },
  "version.system_reject": { actors: ["system"], required: ["cause"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "version.restore_return": { actors: ["system"], required: [], optional: [], counts: [], requiredCounts: [], detail: [] },
  "person.erase": { actors: ["person"], required: [], optional: [], counts: ["versions_to_delete", "withheld"], requiredCounts: [], detail: [] },
  "account.create": { actors: ["local_operator"], required: ["role"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "account.email": { actors: ["person", "local_operator", "provider_staff", "system"], required: ["change"], optional: [], counts: [], requiredCounts: [], detail: ["request_ref"] },
  "account.display_name": { actors: ["person"], required: ["change"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "account.password_change": { actors: ["person"], required: ["cause"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "account.password_disable": { actors: ["system"], required: [], optional: [], counts: [], requiredCounts: [], detail: [] },
  "account.password_reenable": { actors: ["person", "local_operator", "provider_staff"], required: [], optional: [], counts: [], requiredCounts: [], detail: ["request_ref"] },
  "factor.bind": { actors: ["person"], required: ["kind"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "factor.remove": { actors: ["person"], required: ["kind"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "factor.reset": { actors: ["person", "provider_staff", "local_operator"], required: [], optional: [], counts: ["factors_removed", "recovery_codes_removed"], requiredCounts: [], detail: ["request_ref"] },
  "factor.disable": { actors: ["system"], required: ["kind"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "recovery_codes.issue": { actors: ["person"], required: ["cause"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "account.recovery": { actors: ["person"], required: [], optional: [], counts: [], requiredCounts: [], detail: [] },
  "signing_key.rotate": { actors: ["person", "local_operator"], required: [], optional: ["reason"], counts: [], requiredCounts: [], detail: [] },
  "signing_key.revoke": { actors: ["person", "local_operator"], required: ["was_current", "private_part", "reason"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "signing_key.provider_disable": { actors: ["provider_staff"], required: [], optional: [], counts: [], requiredCounts: [], detail: ["request_ref"] },
  "token.issue": { actors: ["person"], required: ["jti"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "setting.observation_window": { actors: ["person"], required: ["old", "new"], optional: [], counts: [], requiredCounts: [], detail: [] },
  "version.approve": { actors: ["person"], required: [], optional: [], counts: [], requiredCounts: [], detail: [] },
  "version.declassify": { actors: ["person"], required: [], optional: [], counts: [], requiredCounts: [], detail: [] },
  "version.declassify_reject": { actors: ["person"], required: [], optional: [], counts: [], requiredCounts: [], detail: [] },
  "version.reject": { actors: ["person"], required: [], optional: [], counts: [], requiredCounts: [], detail: [] },
  "version.withhold": { actors: ["system"], required: [], optional: [], counts: [], requiredCounts: [], detail: [] },
};

describe("the vocabulary table is the spec table", () => {
  it("lists exactly the actions of REQ-AUD-070 and 071", () => {
    expect(Object.keys(ACTIONS).sort()).toEqual(Object.keys(SPEC).sort());
  });

  it("every action name matches the schema's ActionName pattern", () => {
    const re = new RegExp(schema.$defs.ActionName.pattern);
    for (const name of Object.keys(ACTIONS)) expect(name).toMatch(re);
  });

  for (const [name, spec] of Object.entries(SPEC)) {
    it(`${name}: actors, attributes, counts and detail keys equal the spec row`, () => {
      const def = ACTIONS[name]!;
      expect([...def.actors].sort()).toEqual([...spec.actors].sort());
      const required = Object.entries(def.attrs)
        .filter(([, a]) => a.requiredFor === "all")
        .map(([k]) => k)
        .sort();
      expect(required).toEqual([...spec.required].sort());
      expect(Object.keys(def.attrs).sort()).toEqual([...spec.required, ...spec.optional].sort());
      expect(Object.keys(def.counts).sort()).toEqual([...spec.counts].sort());
      expect(
        Object.entries(def.counts)
          .filter(([, c]) => c.required)
          .map(([k]) => k)
          .sort(),
      ).toEqual([...spec.requiredCounts].sort());
      expect([...def.detail].sort()).toEqual([...spec.detail].sort());
    });
  }

  it("the detail keys and verification reasons agree with the schema, the reasons with the spec list", () => {
    expect(schema.$defs.AuditRecord.properties.detail.propertyNames.enum).toEqual(["request_ref"]);
    expect(new Set(Object.values(ACTIONS).flatMap((a) => a.detail))).toEqual(new Set(["request_ref"]));
    expect([...VERIFY_REASONS].sort()).toEqual([...schema.$defs.VerifyResult.properties.first_failure.properties.reason.enum].sort());
    expect(REASONS).toEqual(["key_exposed", "host_compromised", "staff_change", "precaution", "other"]);
    expect(new RegExp(schema.$defs.AuditRecord.properties.attrs.additionalProperties.pattern).test("a b")).toBe(false);
  });
});

const valid: Record<string, AuditEntry> = {
  "audit.start": { action: "audit.start", actor: system },
  "deployment.upgrade": { action: "deployment.upgrade", actor: system, attrs: { step: "seal_builtin_directory" }, counts: { accounts: 3, groups: 2 } },
  "deployment.restore": { action: "deployment.restore", actor: local, attrs: { backup_time: "2026-12-04T09:58:02Z" }, counts: { restored_head_seq: 4, floor_seq_before: 6 } },
  "action.failed": { action: "action.failed", actor: person, attrs: { failed_action: "signing_key.revoke" } },
  "version.delete": { action: "version.delete", actor: personMcp, refs: [ref("version", "iv_1", "deleted"), ref("scope", "sc_1")], counts: { withheld: 2 } },
  "version.restore": { action: "version.restore", actor: person, refs: [ref("version", "iv_1", "restored"), ref("scope", "sc_1")], attrs: { status: "published" } },
  "version.rollback": {
    action: "version.rollback",
    actor: person,
    refs: [ref("agent", "client-1", "selector"), ref("scope", "sc_1"), ref("version", "iv_1", "withheld")],
    attrs: { mode: "withhold", from: "2026-12-01T00:00:00Z", to: "2026-12-02T00:00:00.5Z" },
    counts: { withheld: 1 },
  },
  "version.system_reject": { action: "version.system_reject", actor: system, refs: [ref("version", "iv_1", "returned"), ref("scope", "sc_1", "target")], attrs: { cause: "rollback" } },
  "version.restore_return": { action: "version.restore_return", actor: system, refs: [ref("version", "iv_1", "returned")] },
  "person.erase": { action: "person.erase", actor: person, refs: [ref("person", "usr_bob", "subject")], counts: { versions_to_delete: 3 } },
  "account.create": { action: "account.create", actor: local, refs: [ref("person", "usr_alice", "subject")], attrs: { role: "admin" } },
  "account.email": { action: "account.email", actor: person, refs: [ref("person", "usr_alice", "subject")], attrs: { change: "set" } },
  "account.display_name": { action: "account.display_name", actor: person, refs: [ref("person", "usr_alice", "subject")], attrs: { change: "changed" } },
  "account.password_change": { action: "account.password_change", actor: person, refs: [ref("person", "usr_alice", "subject")], attrs: { cause: "holder" } },
  "account.password_disable": { action: "account.password_disable", actor: system, refs: [ref("person", "usr_alice", "subject")] },
  "account.password_reenable": { action: "account.password_reenable", actor: local, refs: [ref("person", "usr_alice", "subject")] },
  "factor.bind": { action: "factor.bind", actor: person, refs: [ref("person", "usr_alice", "subject"), ref("factor", "fac_AAAAAAAAAAAAAAAAAAAAAA")], attrs: { kind: "totp" } },
  "factor.remove": { action: "factor.remove", actor: person, refs: [ref("person", "usr_alice", "subject"), ref("factor", "fac_AAAAAAAAAAAAAAAAAAAAAA")], attrs: { kind: "passkey" } },
  "factor.reset": { action: "factor.reset", actor: local, refs: [ref("person", "usr_alice", "subject")], counts: { factors_removed: 2 } },
  "factor.disable": { action: "factor.disable", actor: system, refs: [ref("person", "usr_alice", "subject"), ref("factor", "fac_AAAAAAAAAAAAAAAAAAAAAA")], attrs: { kind: "totp" } },
  "recovery_codes.issue": { action: "recovery_codes.issue", actor: person, refs: [ref("person", "usr_alice", "subject")], attrs: { cause: "requested" } },
  "account.recovery": { action: "account.recovery", actor: recovery, refs: [ref("person", "usr_alice", "subject")] },
  "signing_key.rotate": { action: "signing_key.rotate", actor: local, refs: [ref("signing_key", "sk_a", "retired"), ref("signing_key", "sk_b", "new")], attrs: { reason: "precaution" } },
  "signing_key.revoke": {
    action: "signing_key.revoke",
    actor: local,
    refs: [ref("signing_key", "sk_a", "revoked")],
    attrs: { was_current: "true", private_part: "destroyed", reason: "key_exposed" },
  },
  "setting.observation_window": { action: "setting.observation_window", actor: person, attrs: { old: "3600", new: "7200" } },
  "version.approve": { action: "version.approve", actor: person, refs: [ref("version", "iv_1", "published"), ref("version", "iv_0", "superseded"), ref("scope", "sc_1", "target")] },
  "version.declassify": { action: "version.declassify", actor: person, refs: [ref("version", "iv_1", "pending"), ref("scope", "sc_1", "source")] },
  "version.declassify_reject": { action: "version.declassify_reject", actor: person, refs: [ref("version", "iv_1", "returned"), ref("scope", "sc_1", "source")] },
  "version.reject": { action: "version.reject", actor: person, refs: [ref("version", "iv_1", "returned"), ref("scope", "sc_1", "target")] },
  "version.withhold": { action: "version.withhold", actor: system, refs: [ref("version", "iv_1", "withheld"), ref("version", "iv_2", "withheld")] },
};

const refused = (e: AuditEntry, code?: string) => {
  expect(() => validateEntry(e)).toThrow(AuditInputRefused);
  if (code) {
    try {
      validateEntry(e);
    } catch (err) {
      expect((err as AuditInputRefused).reason).toContain(code);
    }
  }
};

describe("validateEntry", () => {
  for (const [name, entry] of Object.entries(valid)) {
    it(`accepts a valid ${name}`, () => {
      expect(() => validateEntry(entry)).not.toThrow();
    });
  }

  it("has a valid entry for every action the build accepts", () => {
    const enabled = Object.entries(ACTIONS)
      .filter(([, d]) => d.enabledInThisBuild)
      .map(([k]) => k);
    const covered = new Set(Object.keys(valid));
    for (const name of enabled) expect(covered.has(name), name).toBe(true);
  });

  it("refuses token.issue and signing_key.provider_disable in this build (Kai N3), while the rows stay as data", () => {
    refused({ action: "token.issue", actor: person, refs: [ref("signing_key", "sk_a")], attrs: { jti: "abc" } }, "not_enabled");
    refused({ action: "signing_key.provider_disable", actor: staff, refs: [ref("signing_key", "sk_a", "revoked")], detail: { request_ref: "R-1" } }, "not_enabled");
    expect(ACTIONS["token.issue"]!.enabledInThisBuild).toBe(false);
    expect(ACTIONS["signing_key.provider_disable"]!.enabledInThisBuild).toBe(false);
  });

  it("refuses an unknown action, attribute key, count key, reference role and reference type", () => {
    refused({ action: "factor.hack", actor: person });
    refused({ ...valid["factor.bind"]!, attrs: { kind: "totp", extra: "x" } }, "attr_key");
    refused({ ...valid["version.delete"]!, counts: { withheld: 1, other: 2 } }, "count_key");
    refused({ ...valid["factor.bind"]!, refs: [ref("person", "usr_alice", "owner"), ref("factor", "fac_AAAAAAAAAAAAAAAAAAAAAA")] }, "ref_role");
    refused({ ...valid["factor.bind"]!, refs: [ref("version", "iv_1", "subject"), ref("factor", "fac_AAAAAAAAAAAAAAAAAAAAAA")] }, "ref_role");
  });

  it("refuses a free-text attribute value, one of 129 characters and one outside the character class, without echoing the value", () => {
    for (const bad of ["a title like this", "x".repeat(129), "café", "line\nbreak", "<b>"]) {
      let thrown: unknown;
      try {
        validateEntry({ ...valid["factor.bind"]!, attrs: { kind: bad } });
      } catch (e) {
        thrown = e;
      }
      expect(thrown).toBeInstanceOf(AuditInputRefused);
      expect(String((thrown as Error).message)).not.toContain(bad);
      expect(String((thrown as AuditInputRefused).reason)).toContain("kind");
    }
  });

  it("refuses a value outside an attribute's closed set", () => {
    refused({ ...valid["factor.bind"]!, attrs: { kind: "sms" } });
    refused({ ...valid["version.restore"]!, attrs: { status: "pending" } });
    refused({ ...valid["recovery_codes.issue"]!, attrs: { cause: "because" } });
    refused({ ...valid["factor.disable"]!, attrs: { kind: "passkey" } });
  });

  it("the reason of signing_key.rotate and revoke is one of the five and nothing else, and rotate by a local operator requires it", () => {
    for (const r of REASONS) {
      expect(() => validateEntry({ ...valid["signing_key.rotate"]!, attrs: { reason: r } })).not.toThrow();
    }
    refused({ ...valid["signing_key.rotate"]!, attrs: { reason: "someone left the company" } });
    refused({ ...valid["signing_key.rotate"]!, attrs: { reason: "Key_Exposed" } });
    refused({ ...valid["signing_key.rotate"]!, attrs: {} }, "attr_missing");
    expect(() => validateEntry({ ...valid["signing_key.rotate"]!, actor: person, attrs: {} })).not.toThrow();
    refused({ ...valid["signing_key.revoke"]!, attrs: { was_current: "true", private_part: "destroyed", reason: "free text" } });
  });

  it("refuses a missing required attribute or count", () => {
    refused({ ...valid["factor.bind"]!, attrs: {} }, "attr_missing");
    refused({ ...valid["deployment.restore"]!, counts: { restored_head_seq: 1 } }, "count_missing");
    refused({ ...valid["deployment.restore"]!, attrs: {} }, "attr_missing");
  });

  it("refuses a role that is not listed or a cardinality the row does not allow", () => {
    refused({ ...valid["factor.bind"]!, refs: [ref("person", "usr_alice", "subject")] }, "ref_missing");
    refused({ ...valid["factor.bind"]!, refs: [ref("person", "usr_alice", "subject"), ref("person", "usr_bob", "subject"), ref("factor", "fac_AAAAAAAAAAAAAAAAAAAAAA")] }, "ref_count");
    refused({ ...valid["version.delete"]!, refs: [ref("scope", "sc_1")] }, "ref_missing");
    refused({ ...valid["version.rollback"]!, refs: [ref("scope", "sc_1"), ref("version", "iv_1", "withheld")] }, "ref_missing");
    refused({ ...valid["version.rollback"]!, refs: [ref("agent", "c", "selector"), ref("person", "usr_a", "selector"), ref("scope", "sc_1")] }, "ref_count");
  });

  it("refuses a wrong actor kind", () => {
    refused({ ...valid["factor.bind"]!, actor: system }, "actor_kind");
    refused({ ...valid["audit.start"]!, actor: person }, "actor_kind");
    refused({ ...valid["version.system_reject"]!, actor: person }, "actor_kind");
  });

  it("a recovery session is accepted only for account.recovery, factor.bind, factor.remove and recovery_codes.issue after_recovery", () => {
    expect(() => validateEntry({ ...valid["account.recovery"]! })).not.toThrow();
    expect(() => validateEntry({ ...valid["factor.bind"]!, actor: recovery })).not.toThrow();
    expect(() => validateEntry({ ...valid["factor.remove"]!, actor: recovery })).not.toThrow();
    expect(() => validateEntry({ ...valid["recovery_codes.issue"]!, actor: recovery, attrs: { cause: "after_recovery" } })).not.toThrow();
    refused({ ...valid["recovery_codes.issue"]!, actor: recovery, attrs: { cause: "requested" } }, "session");
    refused({ ...valid["version.approve"]!, actor: recovery }, "session");
    refused({ ...valid["setting.observation_window"]!, actor: recovery }, "session");
    refused({ ...valid["account.password_reenable"]!, actor: recovery }, "session");
  });

  it("the observation window action takes a page session only", () => {
    refused({ ...valid["setting.observation_window"]!, actor: personMcp }, "session");
  });

  it("a person actor needs a handle, a system actor has none, a local operator follows the OI-34 shape", () => {
    refused({ ...valid["factor.bind"]!, actor: mk("person", "", "page") });
    refused({ ...valid["audit.start"]!, actor: mk("system", "x", "none") });
    expect(() => validateEntry({ ...valid["deployment.restore"]!, actor: localB })).not.toThrow();
    refused({ ...valid["deployment.restore"]!, actor: mk("local_operator", "", "none", "nonempty") });
    refused({ ...valid["deployment.restore"]!, actor: mk("local_operator", "deploy", "none", "empty") });
  });

  it("refuses a detail key outside the action's list", () => {
    refused({ ...valid["factor.bind"]!, detail: { request_ref: "R-1" } }, "detail_key");
    refused({ ...valid["account.email"]!, actor: staff, detail: { note: "x" } }, "detail_key");
    expect(() => validateEntry({ ...valid["account.email"]!, actor: staff, detail: { request_ref: "R-1" } })).not.toThrow();
    refused({ ...valid["account.email"]!, actor: staff, detail: { request_ref: "x".repeat(1001) } }, "detail_value");
  });

  it("holds backup_time and old/new to strict patterns", () => {
    refused({ ...valid["deployment.restore"]!, attrs: { backup_time: "yesterday" } });
    refused({ ...valid["deployment.restore"]!, attrs: { backup_time: "2026-13-45T99:99:99Z" } });
    refused({ ...valid["deployment.restore"]!, attrs: { backup_time: "2026-12-04" } });
    expect(() => validateEntry({ ...valid["deployment.restore"]!, attrs: { backup_time: "2026-12-04T09:58:02+01:00" } })).not.toThrow();
    refused({ ...valid["setting.observation_window"]!, attrs: { old: "3599", new: "7200" } });
    refused({ ...valid["setting.observation_window"]!, attrs: { old: "3600", new: "86401" } });
    refused({ ...valid["setting.observation_window"]!, attrs: { old: "03600", new: "7200" } });
    refused({ ...valid["setting.observation_window"]!, attrs: { old: "3600", new: "7e3" } });
    expect(() => validateEntry({ ...valid["setting.observation_window"]!, attrs: { old: "86400", new: "86400" } })).not.toThrow();
  });

  it("refuses counts that are not unsigned safe integers", () => {
    refused({ ...valid["version.delete"]!, counts: { withheld: -1 } });
    refused({ ...valid["version.delete"]!, counts: { withheld: 1.5 } });
    refused({ ...valid["version.delete"]!, counts: { withheld: Number.MAX_SAFE_INTEGER + 2 } });
  });

  it("refuses an action.failed that names an action outside the table", () => {
    refused({ ...valid["action.failed"]!, attrs: { failed_action: "made.up" } });
    refused({ ...valid["action.failed"]!, attrs: { failed_action: "action.failed" } });
  });

  it("refuses an empty or over-long reference ID and a control character", () => {
    // account.create (OI-35): the first admin only, by the local operator, with role admin.
    refused({ ...valid["account.create"]!, attrs: { role: "member" } }, "attr_value");
    refused({ ...valid["account.create"]!, attrs: {} }, "attr_missing");
    refused({ ...valid["account.create"]!, actor: person }, "actor");
    refused({ ...valid["account.create"]!, refs: [] }, "ref_missing");
    // A factor reference has the shape newFactorRef makes (fix round 1 item 12): a credential ID, a nickname or a wrong length is refused whatever the type said.
    for (const bad of ["fct_1", "AAAAAAAAAAAAAAAAAAAAAA", "fac_short", "fac_" + "A".repeat(23), "fac_AAAAAAAAAAAAAAAAAAAAA!", "my phone", "fac_AAAAAAAAAAAAAAAAAAAAAA\n"]) {
      refused({ ...valid["factor.bind"]!, refs: [ref("person", "usr_alice", "subject"), ref("factor", bad)] }, "ref_id");
    }
    refused({ ...valid["factor.disable"]!, refs: [ref("person", "usr_alice", "subject"), ref("factor", "dGhpcyBpcyBhIGNyZWRlbnRpYWwgSUQ")] }, "ref_id");
    refused({ ...valid["factor.bind"]!, refs: [ref("person", "", "subject"), ref("factor", "fac_AAAAAAAAAAAAAAAAAAAAAA")] });
    refused({ ...valid["factor.bind"]!, refs: [ref("person", "x".repeat(2049), "subject"), ref("factor", "fac_AAAAAAAAAAAAAAAAAAAAAA")] });
    refused({ ...valid["factor.bind"]!, refs: [ref("person", "usr\nx", "subject"), ref("factor", "fac_AAAAAAAAAAAAAAAAAAAAAA")] });
  });

  it("every attribute and count key of the vocabulary is plain ASCII, so byte order and code unit order agree", () => {
    const keys = Object.values(ACTIONS).flatMap((a) => [...Object.keys(a.attrs), ...Object.keys(a.counts)]);
    for (const k of keys) expect(k).toMatch(/^[a-z_]{1,32}$/);
  });
});

describe("the builders of slice 2c (REQ-AUD-070: account.password_change and deployment.upgrade)", () => {
  const handle = "usr_alice" as never;

  it("passwordChange builds a record the validator accepts, for both causes, and nothing else rides on it", () => {
    for (const cause of ["holder", "last_factor_removed"] as const) {
      const e = actions.passwordChange({ actor: person, subject: handle, cause });
      expect(() => validateEntry(e)).not.toThrow();
      expect(e).toMatchObject({ action: "account.password_change", attrs: { cause }, refs: [{ type: "person", role: "subject", id: "usr_alice" }] });
      expect(Object.keys(e).sort()).toEqual(["action", "actor", "attrs", "refs"]);
    }
    expect(ACTIONS["account.password_change"]!.enabledInThisBuild).toBe(true);
  });

  it("passwordChange refuses a cause outside the two values, an MCP or recovery session and a missing subject", () => {
    expect(() => actions.passwordChange({ actor: person, subject: handle, cause: "admin" as never })).toThrow(AuditInputRefused);
    expect(() => actions.passwordChange({ actor: person, subject: handle, cause: undefined as never })).toThrow(AuditInputRefused);
    expect(() => actions.passwordChange({ actor: personMcp, subject: handle, cause: "holder" })).toThrow(AuditInputRefused);
    expect(() => actions.passwordChange({ actor: recovery, subject: handle, cause: "holder" })).toThrow(AuditInputRefused);
    expect(() => actions.passwordChange({ actor: system, subject: handle, cause: "holder" })).toThrow(AuditInputRefused);
  });

  it("deploymentUpgrade builds a system record with the step and both counts and no reference", () => {
    const e = actions.deploymentUpgrade({ step: "seal_builtin_directory", accounts: 3, groups: 0 });
    expect(() => validateEntry(e)).not.toThrow();
    expect(e).toMatchObject({ action: "deployment.upgrade", attrs: { step: "seal_builtin_directory" }, counts: { accounts: 3, groups: 0 } });
    expect(e.refs ?? []).toEqual([]);
    expect(e.actor.kind).toBe("system");
    expect(ACTIONS["deployment.upgrade"]!.enabledInThisBuild).toBe(true);
  });

  it("deploymentUpgrade refuses a step outside the list, a missing count and a non-system actor", () => {
    expect(() => actions.deploymentUpgrade({ step: "other" as never, accounts: 1, groups: 1 })).toThrow(AuditInputRefused);
    expect(() => actions.deploymentUpgrade({ step: "seal_builtin_directory", accounts: undefined as never, groups: 1 })).toThrow(AuditInputRefused);
    expect(() => actions.deploymentUpgrade({ step: "seal_builtin_directory", accounts: 1, groups: undefined as never })).toThrow(AuditInputRefused);
    refused({ action: "deployment.upgrade", actor: local, attrs: { step: "seal_builtin_directory" }, counts: { accounts: 1, groups: 1 } }, "actor");
    refused({ action: "deployment.upgrade", actor: system, attrs: { step: "seal_builtin_directory" }, counts: { accounts: 1, groups: 1 }, refs: [ref("person", "usr_alice", "subject")] }, "ref");
    refused({ action: "deployment.upgrade", actor: system, attrs: { step: "seal_builtin_directory" }, counts: { accounts: 1, groups: 1, extra: 2 } }, "count_key");
  });

  it("neither record carries a name, a hash or a handle beyond the subject", () => {
    const upgrade = JSON.stringify(actions.deploymentUpgrade({ step: "seal_builtin_directory", accounts: 3, groups: 2 }));
    expect(upgrade).not.toMatch(/usr_|per_|\$argon2/);
    const change = JSON.stringify(actions.passwordChange({ actor: person, subject: handle, cause: "holder" }));
    expect(change.match(/usr_[a-z]+/g)).toEqual(["usr_alice", "usr_alice"]); // the actor and the one subject reference, nothing more
    expect(change).not.toMatch(/\$argon2|password"|hash/);
  });
});
