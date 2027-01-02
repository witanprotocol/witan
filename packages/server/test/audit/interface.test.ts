// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import type { Pool, PoolClient } from "pg";
import { describe, expect, it } from "vitest";
import {
  actions,
  AuditInputRefused,
  AuditUnavailable,
  factorRefFromStore,
  localOperatorActor,
  newFactorRef,
  pageActor,
  systemActor,
  validateEntry,
  withAuditedTx,
  type ActionId,
  type Audit,
  type AuditEntry,
  type FactorRef,
} from "../../src/audit/index.js";
import type { PersonHandle } from "../../src/directory/types.js";

// The contract slice 2b writes against (Task 12). Most of it is a type contract: `tsc` over this file is half of the test, because an unused
// `@ts-expect-error` is itself an error.
const alice = "person_alice" as PersonHandle;
const page = pageActor({
  id: "s1",
  handle: alice,
  createdAt: new Date(0),
  secondFactorAt: new Date(0),
  kind: "full",
  factorKind: "totp",
  passwordUnheld: true,
});
const factor = newFactorRef();
const act = "act_0123456789abcdef" as ActionId;
/** Code that must not compile. It is type checked and never run. */
const typeOnly = (_f: () => void): void => undefined;

describe("the entry builders", () => {
  it("each builds an entry the vocabulary accepts, for the actor the action allows", () => {
    const entries: AuditEntry[] = [
      actions.versionApprove({
        actor: page,
        published: "v2",
        superseded: "v1",
        targetScope: "s_team",
      }),
      actions.versionApprove({
        actor: page,
        published: "v2",
        targetScope: "s_team",
      }),
      actions.versionDeclassify({
        actor: page,
        pending: "v3",
        sourceScope: "s_team",
      }),
      actions.versionReject({
        actor: page,
        returned: "v4",
        targetScope: "s_team",
      }),
      actions.factorBind({ actor: page, subject: alice, factor, kind: "totp" }),
      actions.factorRemove({
        actor: page,
        subject: alice,
        factor,
        kind: "passkey",
      }),
      actions.factorReset({
        actor: localOperatorActor(),
        subject: alice,
        reason: "factors_lost",
        factorsRemoved: 2,
        recoveryCodesRemoved: 10,
      }),
      actions.factorReset({ actor: page, subject: alice, reason: "other" }),
      actions.factorDisable({ subject: alice, factor, kind: "totp" }),
      actions.recoveryCodesIssue({
        actor: page,
        subject: alice,
        cause: "requested",
      }),
      actions.accountPasswordDisable({ subject: alice }),
      actions.accountPasswordReenable({
        actor: localOperatorActor(),
        subject: alice,
      }),
      actions.accountEmail({ actor: page, subject: alice, change: "changed" }),
      actions.accountDisplayName({
        actor: page,
        subject: alice,
        change: "removed",
      }),
      actions.versionSystemReject({
        actionId: act,
        returned: "v5",
        targetScope: "s_team",
        cause: "rollback",
      }),
      actions.versionWithhold({ actionId: act, withheld: ["v6", "v7"] }),
      actions.actionFailed({
        actionId: act,
        actor: page,
        failedAction: "version.approve",
      }),
    ];
    for (const e of entries) expect(() => validateEntry(e), e.action).not.toThrow();
    expect(entries.map((e) => e.action)).toContain("factor.reset");
  });

  it("the entry names the references the vocabulary lists, with the roles the vocabulary lists, and nothing else", () => {
    const e = actions.versionApprove({
      actor: page,
      published: "v2",
      superseded: "v1",
      targetScope: "s_team",
    });
    expect(e.action).toBe("version.approve");
    expect(e.refs).toEqual([
      { type: "version", role: "published", id: "v2" },
      { type: "version", role: "superseded", id: "v1" },
      { type: "scope", role: "target", id: "s_team" },
    ]);
    expect(e.attrs ?? {}).toEqual({});
    const f = actions.factorBind({
      actor: page,
      subject: alice,
      factor,
      kind: "totp",
    });
    expect(f.refs).toEqual([
      { type: "person", role: "subject", id: alice },
      { type: "factor", role: "", id: factor },
    ]);
    expect(f.attrs).toEqual({ kind: "totp" });
  });

  it("a value the vocabulary does not allow is refused when the entry is built, whatever the type said", () => {
    expect(() =>
      actions.accountEmail({
        actor: page,
        subject: alice,
        change: "bogus" as never,
      }),
    ).toThrow(AuditInputRefused);
    expect(() =>
      actions.factorBind({
        actor: page,
        subject: alice,
        factor,
        kind: "sms" as never,
      }),
    ).toThrow(AuditInputRefused);
    expect(() =>
      actions.versionApprove({
        actor: page,
        published: "",
        targetScope: "s_team",
      }),
    ).toThrow(AuditInputRefused);
    // The actor kind is the vocabulary's: a page person may not record a system action through a hand-made entry either.
    expect(() =>
      validateEntry({
        ...actions.accountPasswordDisable({ subject: alice }),
        actor: page,
      }),
    ).toThrow(AuditInputRefused);
  });

  it("a builder takes no attribute outside its action's list, and no extra field at all (compile time)", () => {
    typeOnly(() => {
      // @ts-expect-error an attribute the action does not have
      actions.accountEmail({ actor: page, subject: alice, change: "set", cause: "requested" });
      // @ts-expect-error `change` is a closed set
      actions.accountEmail({ actor: page, subject: alice, change: "renamed" });
      // @ts-expect-error `kind` is a closed set
      actions.factorBind({ actor: page, subject: alice, factor, kind: "sms" });
      // @ts-expect-error a required reference is missing
      actions.versionApprove({ actor: page, published: "v2" });
    });
  });

  it("an actor is a verified value, never a string or a handle (compile time)", () => {
    typeOnly(() => {
      // @ts-expect-error a string is not an actor
      actions.accountEmail({ actor: "person_alice", subject: alice, change: "set" });
      // @ts-expect-error the subject is a person handle
      actions.accountEmail({ actor: page, subject: "person_alice", change: "set" });
      // @ts-expect-error a system action takes no actor
      actions.accountPasswordDisable({ actor: page, subject: alice });
    });
    expect(systemActor().kind).toBe("system");
  });
});

describe("FactorRef", () => {
  it("cannot be made from a string, and a credential ID or nickname does not pass the one door that reads a stored reference (REQ-CRYPT-111 item 9)", () => {
    typeOnly(() => {
      // @ts-expect-error a plain string is not a FactorRef
      const bad: FactorRef = "fac_AAAAAAAAAAAAAAAAAAAAAA";
      // @ts-expect-error nor is it accepted by a builder
      actions.factorBind({ actor: page, subject: alice, factor: "fac_AAAAAAAAAAAAAAAAAAAAAA", kind: "totp" });
      void bad;
    });
    for (const credentialId of ["AQIDBAUGBwgJCgsMDQ4PEA", "my phone", "", "fac_short", `fac_${"A".repeat(40)}`, "fac_AAAAAAAAAAAAAAAAAAAAA="]) {
      expect(() => factorRefFromStore(credentialId), credentialId).toThrow();
    }
  });

  it("a new one is random, has the stored shape, and survives a round trip through the stored string", () => {
    const refs = new Set(Array.from({ length: 50 }, () => newFactorRef()));
    expect(refs.size).toBe(50);
    for (const r of refs) {
      expect(r).toMatch(/^fac_[A-Za-z0-9_-]{22}$/);
      expect(factorRefFromStore(r)).toBe(r);
    }
  });
});

describe("caused records", () => {
  it("take the causing action's ID, carry it, and have no way to make one (compile time and in the source)", () => {
    typeOnly(() => {
      // @ts-expect-error the causing action's ID is required
      actions.versionSystemReject({
        returned: "v5",
        targetScope: "s_team",
        cause: "rollback",
      });
      // @ts-expect-error nor can a plain string stand for it
      actions.versionWithhold({ actionId: "act_x", withheld: ["v6"] });
      // @ts-expect-error `withheld` has at least one version
      actions.versionWithhold({ actionId: act, withheld: [] });
      // @ts-expect-error an action.failed record names the action that failed
      actions.actionFailed({ actionId: act, actor: page });
    });
    expect(
      actions.versionSystemReject({
        actionId: act,
        returned: "v5",
        targetScope: "s_team",
        cause: "rollback",
      }).actionId,
    ).toBe(act);
    expect(actions.versionWithhold({ actionId: act, withheld: ["v6"] }).actionId).toBe(act);
    expect(
      actions.actionFailed({
        actionId: act,
        actor: page,
        failedAction: "version.approve",
      }).actionId,
    ).toBe(act);
    const source = readFileSync(new URL("../../src/audit/index.ts", import.meta.url), "utf8");
    const caused = source.slice(source.indexOf("versionSystemReject: ("), source.indexOf("// end of caused records"));
    expect(caused.length).toBeGreaterThan(100);
    expect(caused).not.toMatch(/newActionId|mintId/);
  });

  it("action.failed cannot name the actions that never fail as an action", () => {
    expect(() =>
      actions.actionFailed({
        actionId: act,
        actor: page,
        failedAction: "action.failed",
      }),
    ).toThrow(AuditInputRefused);
    expect(() =>
      actions.actionFailed({
        actionId: act,
        actor: page,
        failedAction: "audit.start",
      }),
    ).toThrow(AuditInputRefused);
    expect(() =>
      actions.actionFailed({
        actionId: act,
        actor: page,
        failedAction: "no.such.action",
      }),
    ).toThrow(AuditInputRefused);
  });
});

describe("the append takes a transaction client", () => {
  it("a plain pool is not a client: audit.append(pool, ...) does not compile", () => {
    const never = (audit: Audit, pool: Pool, client: PoolClient): void => {
      // @ts-expect-error a pool is not a transaction client
      void audit.append(pool, { floor: undefined } as never, actions.accountRecovery({ actor: page, subject: alice }));
      void audit.append(client, { floor: undefined } as never, actions.accountPasswordDisable({ subject: alice }));
    };
    expect(typeof never).toBe("function");
  });
});

describe("withAuditedTx", () => {
  const seen: string[] = [];
  const fakeAudit = (): Audit =>
    ({
      beginFloor: async () => ({ floor: undefined }),
      append: async () => ({ epoch: 1, seq: 1, mac: Buffer.alloc(32) }),
      newActionId: () => act,
      afterCommit: async () => undefined,
      retryFloorRaise: async () => true,
    }) as unknown as Audit;
  const fakePool = (): Pick<Pool, "connect"> => ({
    connect: (async () => ({
      query: async (sql: string) => {
        seen.push(sql);
        return { rows: [] };
      },
      release: () => undefined,
    })) as never,
  });
  const collide = (code: string, constraint?: string) =>
    Object.assign(new Error("collision"), {
      code,
      ...(constraint ? { constraint } : {}),
    });

  it("runs the whole work again on 40001 and on a primary key collision of the log, at most 3 times, then AuditUnavailable", async () => {
    for (const err of [collide("40001"), collide("23505", "audit_records_pkey")]) {
      let calls = 0;
      await expect(
        withAuditedTx(fakeAudit(), fakePool(), async () => {
          calls++;
          throw err;
        }),
      ).rejects.toBeInstanceOf(AuditUnavailable);
      expect(calls).toBe(3);
    }
  });

  it("succeeds when a later attempt does, and does not retry any other error or another unique violation", async () => {
    let calls = 0;
    const out = await withAuditedTx(fakeAudit(), fakePool(), async () => {
      calls++;
      if (calls < 3) throw collide("40001");
      return "done";
    });
    expect([out, calls]).toEqual(["done", 3]);
    for (const err of [collide("23505", "something_else"), new Error("boom")]) {
      let n = 0;
      await expect(
        withAuditedTx(fakeAudit(), fakePool(), async () => {
          n++;
          throw err;
        }),
      ).rejects.toBe(err);
      expect(n).toBe(1);
    }
  });

  it("starts at REPEATABLE READ unless the caller passes its own begin", async () => {
    seen.length = 0;
    await withAuditedTx(fakeAudit(), fakePool(), async () => undefined);
    expect(seen[0]).toBe("begin isolation level repeatable read");
    seen.length = 0;
    await withAuditedTx(fakeAudit(), fakePool(), async () => undefined, {
      begin: async (c) => void (await c.query("begin isolation level repeatable read; set local role x")),
    });
    expect(seen[0]).toContain("set local role x");
  });
});

describe("import scan", () => {
  const src = new URL("../../src", import.meta.url).pathname.replace(/\/$/, "");
  const walk = (dir: string, out: string[] = []): string[] => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) walk(p, out);
      else if (p.endsWith(".ts")) out.push(p);
    }
    return out;
  };
  const files = walk(src);

  it("no module outside src/audit/ imports the append path, the transaction wrapper, the guard or the floor directly: they use src/audit/index.ts (bootstrap.ts builds the one Audit)", () => {
    const offenders = files
      .filter((f) => !f.startsWith(`${src}/audit/`) && !f.endsWith("/bootstrap.ts"))
      .filter((f) => /from\s+"(\.\.?\/)+audit\/(append|tx|guard|floor)\.js"/.test(readFileSync(f, "utf8")))
      .map((f) => f.slice(src.length + 1));
    expect(offenders).toEqual([]);
  });

  it("the integrity alert never takes a second client of the pool that serves the action: bootstrap gives the audit log its own one-connection alert pool (fix round 1 item 5)", () => {
    const text = readFileSync(`${src}/bootstrap.ts`, "utf8");
    expect(text).toMatch(/const alertPool = createPool\(runtime, \{ max: 1 \}\)/);
    expect(text).toMatch(/createAudit\(\{[^}]*alerts: alertPool/);
    expect(text).not.toMatch(/createAudit\(\{[^}]*alerts: pool\b/);
  });

  // The modules that read or write the log, and the only callers of the floor writers (fix round 1 item 15). A new module that touches the table or the
  // floor must be added here on purpose, so the one append path, the verifier and the restore stay the only writers.
  const mentions = (needle: RegExp): string[] =>
    files
      .filter((f) => needle.test(readFileSync(f, "utf8").replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "")))
      .map((f) => f.slice(src.length + 1))
      .sort();

  it("only the listed modules name the audit_records table", () => {
    expect(mentions(/\baudit_records\b/)).toEqual([
      "audit/append.ts", // the one writer
      "audit/export.ts",
      "audit/gate.ts",
      "audit/in-progress.ts", // what a resumer may finish: only what a record with a right MAC names
      "audit/restore.ts", // the restore record
      "audit/setup.ts", // audit.start
      "audit/verify.ts",
      "audit/view.ts",
      "cli/restore.ts",
      "crypto/key-service.ts", // the whole-store check before an org key is made (fix round 1 item 6)
      "directory/erasure-block.ts", // reads the erasure's first record (fix round 1 item 9)
      "test-seam/audit-seam.ts", // the test build's head and verify routes
    ]);
  });

  it("only audit/floor.ts raises the floor, only audit/restore.ts lowers it, and only audit/setup.ts turns the start marker into the floor", () => {
    expect(mentions(/\.raiseAuditFloor\(/)).toEqual(["audit/floor.ts"]);
    expect(mentions(/\.lowerAuditFloor\(/)).toEqual(["audit/restore.ts"]);
    expect(mentions(/\.replaceMarkerWithFloor\(/)).toEqual(["audit/setup.ts"]);
  });

  it("a FactorRef is made only in factor-ref.ts", () => {
    const offenders = files
      .filter((f) => !f.endsWith("audit/factor-ref.ts") && /\bas\s+FactorRef\b/.test(readFileSync(f, "utf8")))
      .map((f) => f.slice(src.length + 1));
    expect(offenders).toEqual([]);
  });
});
