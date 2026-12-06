// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { offeredTo } from "../../src/items/declass.js";
import { startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";

// The wall under the declassification confirm (BP-26 Task 11, migration 0051): what the app role may read and change in `declassifications`, whatever the
// application code does. Every policy states its whole condition in WITH CHECK (Kai's rule), so no policy of the table can be combined with another's.
describe("the app role and declassification requirements", () => {
  let a: ApprovalEnv;
  beforeAll(async () => {
    a = await startApprovalEnv();
  });
  afterAll(async () => {
    await a.stop();
  });
  const pool = () => a.e.k.db.pool;

  beforeEach(async () => {
    await a.e.reset();
    await pool().query("delete from proposals");
    await pool().query("delete from scope_stewards");
    await pool().query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2", [a.e.w.scopes.fin, a.e.w.carol]);
    await pool().query("insert into group_members (group_id, person_id) select g.id, p.id from groups g, persons p where g.id = md5('G-fin')::uuid and p.person_handle = $1 on conflict do nothing", [a.e.w.carol]);
  });

  /** Runs statements as the app role for this person in one transaction, then rolls back. Returns the outcome of each. */
  async function asApp(person: string, statements: Array<[string, unknown[]]>): Promise<string[]> {
    const c = await a.e.k.db.app.connect();
    const out: string[] = [];
    try {
      await c.query("begin");
      await c.query("select set_config('witan.person', $1, true), set_config('witan.own_scope', $2, true), set_config('witan.read_scopes', '', true), set_config('witan.steward_scopes', '', true)", [
        person,
        a.e.w.scopes.priv.carol,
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
  const confirm = (id: string, by: string): [string, unknown[]] => ["update declassifications set state = 'confirmed', confirmed_by = $2, confirmed_at = now() where id = $1", [id, by]];

  async function offered(person: string, asked: string) {
    const c = await a.e.k.db.app.connect();
    try {
      await c.query("begin");
      await c.query("select set_config('witan.person', $1, true)", [person]);
      return (await offeredTo(c, asked)).map((r) => r.id);
    } finally {
      await c.query("rollback").catch(() => undefined);
      c.release();
    }
  }

  async function request() {
    const src = await a.e.put({ scope: a.e.w.scopes.fin, kind: "group", status: "published", writer: a.e.w.carol, title: "Finance source", content: "Salary bands" });
    const id = await a.proposal({ target: a.e.w.scopes.org, kind: "org", requires: [a.e.w.scopes.fin], writer: a.e.w.alice });
    await a.e.source(id, src, "declared", a.e.w.scopes.fin);
    const row = (await pool().query<{ id: string }>("select id from declassifications where proposal_version_id = $1", [id])).rows[0] as { id: string };
    return { id, req: row.id };
  }

  it("a qualifying steward reads the request and confirms it as themselves; a confirmed request is not confirmed again", async () => {
    const { req } = await request();
    expect(await offered(a.e.w.carol, a.e.w.carol)).toEqual([req]);
    expect(await asApp(a.e.w.carol, [confirm(req, a.e.w.carol), confirm(req, a.e.w.carol)])).toEqual(["ok 1", "ok 0"]);
  });

  it("nobody else: not as another person, not for a non-steward, and the function answers only for the connection's person", async () => {
    const { req } = await request();
    // Another person named as the confirmer: the new row fails its WITH CHECK.
    expect((await asApp(a.e.w.carol, [confirm(req, a.hana)]))[0]).toBe("error 42501");
    // A person who is not a steward of the recorded scope sees no row to update.
    expect(await asApp(a.erin, [confirm(req, a.erin)])).toEqual(["ok 0"]);
    expect(await asApp(a.e.w.alice, [confirm(req, a.e.w.alice)])).toEqual(["ok 0"]);
    expect(await offered(a.erin, a.e.w.carol)).toEqual([]); // asked for someone else: nothing
    expect(await offered(a.erin, a.erin)).toEqual([]);
    expect((await pool().query("select state from declassifications where id = $1", [req])).rows[0].state).toBe("required");
  });

  it("no other change: not back to required, not void to confirmed, not to rejected", async () => {
    const { req } = await request();
    await pool().query("update declassifications set state = 'confirmed', confirmed_by = $2, confirmed_at = now() where id = $1", [req, a.e.w.carol]);
    expect((await asApp(a.e.w.carol, [["update declassifications set state = 'required', confirmed_by = null, confirmed_at = null where id = $1", [req]]]))[0]).toMatch(/^(ok 0|error)/);
    await pool().query("update declassifications set state = 'void', confirmed_by = null, confirmed_at = null where id = $1", [req]);
    expect(await asApp(a.e.w.carol, [confirm(req, a.e.w.carol)])).toEqual(["ok 0"]);
    await pool().query("update declassifications set state = 'required' where id = $1", [req]);
    expect((await asApp(a.e.w.carol, [["update declassifications set state = 'rejected' where id = $1", [req]]]))[0]).toMatch(/^(ok 0|error)/);
  });

  it("not while the proposal waits for another writer's pending source (REQ-SEC-052), not after the steward role is gone, not once the proposal is closed", async () => {
    const { id, req } = await request();
    const other = await a.proposal({ writer: a.e.w.bob, title: "Pending of another writer" });
    await a.e.source(id, other, "observed", a.e.w.scopes.fin);
    expect(await asApp(a.e.w.carol, [confirm(req, a.e.w.carol)])).toEqual(["ok 0"]);
    await pool().query("delete from version_sources where source_version_id = $1", [other]);
    await pool().query("delete from scope_stewards");
    expect(await asApp(a.e.w.carol, [confirm(req, a.e.w.carol)])).toEqual(["ok 0"]);
    await pool().query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2", [a.e.w.scopes.fin, a.e.w.carol]);
    expect(await asApp(a.e.w.carol, [confirm(req, a.e.w.carol)])).toEqual(["ok 1"]);
    await pool().query("update proposals set state = 'withdrawn' where version_id = $1", [id]);
    expect(await asApp(a.e.w.carol, [confirm(req, a.e.w.carol)])).toEqual(["ok 0"]);
  });
});
