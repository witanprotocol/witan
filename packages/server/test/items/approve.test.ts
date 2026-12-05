// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { openProposal } from "../../src/items/declass.js";
import { startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";

// The wall under the approve code (BP-26 Task 10, migration 0050): whatever the application code does, the app role changes a version's status along the
// three edges only, publishes only what a steward may publish now, and a policy that was written for one edge cannot be combined with another's
// (Kai's rule: each policy states its whole condition in WITH CHECK).
describe("the app role and publication", () => {
  let a: ApprovalEnv;
  beforeAll(async () => {
    a = await startApprovalEnv();
  });
  afterAll(async () => {
    await a.stop();
  });

  /** Runs statements as the app role in one transaction with the settings of a person, then rolls back. Returns the outcome of each. */
  async function asApp(person: string, own: string, stewards: string[], statements: Array<[string, unknown[]]>): Promise<string[]> {
    const c = await a.e.k.db.app.connect();
    const out: string[] = [];
    try {
      await c.query("begin");
      await c.query("select set_config('witan.person', $1, true), set_config('witan.own_scope', $2, true), set_config('witan.steward_scopes', $3, true), set_config('witan.read_scopes', $3, true), set_config('witan.private_scope', $2, true)", [
        person,
        own,
        stewards.join(","),
      ]);
      for (const [sql, params] of statements) {
        await c.query("savepoint s");
        try {
          const r = await c.query(sql, params);
          out.push(`ok ${String(r.rowCount)}`);
        } catch (e) {
          out.push(`error ${(e as { code?: string }).code ?? ""}`);
          await c.query("rollback to savepoint s");
        }
      }
    } finally {
      await c.query("rollback").catch(() => undefined);
      c.release();
    }
    return out;
  }
  const publish = (id: string, scope: string, kind: string, approver: string): [string, unknown[]] => [
    `update item_versions set status = 'published', scope_id = $2, scope_kind = $3, target_scope_id = null, target_scope_kind = null, trust_level = 'reviewed',
            version_number = 1, approver_handle = $4, approved_at = now() where id = $1`,
    [id, scope, kind, approver],
  ];

  it("a steward's connection publishes a ready pending version of their scope", async () => {
    const id = await a.proposal();
    const [r] = await asApp(a.e.w.carol, a.e.w.scopes.priv.carol, [a.e.w.scopes.fin], [publish(id, a.e.w.scopes.fin, "group", a.e.w.carol)]);
    expect(r).toBe("ok 1");
  });

  it("not for someone who stewards another scope, not into another scope, not as another approver, not without readiness", async () => {
    const id = await a.proposal();
    const other = await asApp(a.hana, a.e.w.scopes.priv.carol, [a.e.w.scopes.other], [publish(id, a.e.w.scopes.other, "group", a.hana)]);
    expect(other).toEqual(["ok 0"]); // the row is not visible to an update by someone who does not steward its target
    const wrongScope = await asApp(a.e.w.carol, a.e.w.scopes.priv.carol, [a.e.w.scopes.fin, a.e.w.scopes.other], [publish(id, a.e.w.scopes.other, "group", a.e.w.carol)]);
    expect(wrongScope[0]).toBe("error 42501");
    const asOther = await asApp(a.e.w.carol, a.e.w.scopes.priv.carol, [a.e.w.scopes.fin], [publish(id, a.e.w.scopes.fin, "group", a.hana)]);
    expect(asOther[0]).toBe("error 42501");
    await a.e.k.db.pool.query("insert into declassifications (proposal_version_id, recorded_scope_id) values ($1, $2)", [id, a.e.w.scopes.other]);
    const notReady = await asApp(a.e.w.carol, a.e.w.scopes.priv.carol, [a.e.w.scopes.fin], [publish(id, a.e.w.scopes.fin, "group", a.e.w.carol)]);
    expect(notReady).toEqual(["ok 0"]);
    await a.e.k.db.pool.query("delete from declassifications");
  });

  it("a private version is never published directly, even by its writer for a scope they steward (the edge trigger)", async () => {
    const priv = await a.e.put({ scope: a.e.w.scopes.priv.carol, kind: "private", writer: a.e.w.carol, title: "Mine", content: "Private draft" });
    const [r] = await asApp(a.e.w.carol, a.e.w.scopes.priv.carol, [a.e.w.scopes.fin], [publish(priv, a.e.w.scopes.fin, "group", a.e.w.carol)]);
    expect(r).toMatch(/^error/);
  });

  it("a pending version is never retargeted through any policy, not even by a writer who stewards both scopes", async () => {
    const id = await a.proposal({ writer: a.e.w.alice });
    await a.e.k.db.pool.query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2", [a.e.w.scopes.fin, a.e.w.alice]);
    try {
      const [r] = await asApp(
        a.e.w.alice,
        a.e.w.scopes.priv.alice,
        [a.e.w.scopes.fin],
        [["update item_versions set target_scope_id = $2, target_scope_kind = 'group' where id = $1", [id, a.e.w.scopes.other]]],
      );
      expect(r).toMatch(/^error/);
    } finally {
      await a.e.k.db.pool.query("delete from scope_stewards where person_id = (select id from persons where person_handle = $1)", [a.e.w.alice]);
    }
  });

  it("the proposal closes only after the caller published the version, and the approve event only for a version the caller published", async () => {
    const id = await a.proposal();
    const close: [string, unknown[]] = ["update proposals set state = 'approved', decided_at = now(), decided_by = $2 where version_id = $1", [id, a.e.w.carol]];
    const event: [string, unknown[]] = ["insert into version_events (version_id, event, actor_handle, at) values ($1, 'approve', $2, now())", [id, a.e.w.carol]];
    const alone = await asApp(a.e.w.carol, a.e.w.scopes.priv.carol, [a.e.w.scopes.fin], [close, event]);
    expect(alone).toEqual(["ok 0", "error 42501"]);
    const inOrder = await asApp(a.e.w.carol, a.e.w.scopes.priv.carol, [a.e.w.scopes.fin], [publish(id, a.e.w.scopes.fin, "group", a.e.w.carol), close]);
    expect(inOrder).toEqual(["ok 1", "ok 1"]);
  });

  it("the proposal reference is new at every opening of the proposal", async () => {
    const id = await a.proposal();
    const first = await a.refOf(id);
    await openProposal(a.e.k.db.pool, { versionId: id, writerHandle: a.e.w.alice, targetScopeId: a.e.w.scopes.fin, scopeIds: [], at: a.e.k.clock.now() });
    expect(await a.refOf(id)).not.toBe(first);
  });
});
