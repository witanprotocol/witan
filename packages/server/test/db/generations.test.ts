// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The generations an admin form is bound to (REQ-SEC-049, plan Task 2, #277 item 9 Q7): raised by triggers, so every writer raises them, whatever path it
// takes (an admin action, a registry reset, the CLI, the upgrade path, the seam): the serving role and the owner alike. Bookkeeping changes do not.
import { randomUUID } from "node:crypto";
import type { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { insertBareUser, insertGroup } from "../helpers/accounts.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

const gen = async (db: Pick<Pool, "query">, table: "users" | "groups" | "scopes" | "agents", where: string, id: string): Promise<number> =>
  Number((await db.query<{ generation: string }>(`select generation from ${table} where ${where} = $1`, [id])).rows[0]?.generation);

describe("generations", () => {
  let db: TestDb;
  let orgId: string;
  beforeAll(async () => {
    db = await startTestDb();
    orgId = (await db.pool.query<{ org_id: string }>("select org_id from org")).rows[0]?.org_id ?? "org";
  });
  afterAll(async () => db?.stop());

  const newScope = async (): Promise<string> => {
    const id = `sc_${randomUUID().replace(/-/g, "").slice(0, 26)}`;
    await db.pool.query("insert into scopes (id, org_id, kind, sealed_name) values ($1, $2, 'group', decode('00', 'hex'))", [id, orgId]);
    return id;
  };
  const newAgent = async (): Promise<string> => {
    const id = `https://agent-${randomUUID()}.example/client`;
    await db.pool.query("insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level) values ($1, $2, 'client_id_metadata', 'none', '{a.example}', 'A2')", [id, orgId]);
    return id;
  };

  it("an account's status and admin role raise its generation; its creation time does not", async () => {
    const personId = await insertBareUser(db.pool, `h-${randomUUID()}`);
    expect(await gen(db.pool, "users", "person_id", personId)).toBe(1);
    await db.app.query("update users set status = 'disabled' where person_id = $1", [personId]);
    await db.pool.query("update users set is_admin = true where person_id = $1", [personId]);
    expect(await gen(db.pool, "users", "person_id", personId)).toBe(3);
    await db.pool.query("update users set status = 'disabled', created_at = now() where person_id = $1", [personId]);
    expect(await gen(db.pool, "users", "person_id", personId)).toBe(3);
  });

  it("a group's name and every member change raise the group's generation, on the serving role too", async () => {
    const groupId = await insertGroup(db.pool, `g-${randomUUID()}`);
    const personId = await insertBareUser(db.pool, `h-${randomUUID()}`);
    await db.app.query("update groups set sealed_name = decode('01', 'hex') where id = $1", [groupId]);
    expect(await gen(db.pool, "groups", "id", groupId)).toBe(2);
    await db.app.query("insert into group_members (group_id, person_id) values ($1, $2)", [groupId, personId]);
    expect(await gen(db.pool, "groups", "id", groupId)).toBe(3);
    await db.app.query("delete from group_members where group_id = $1", [groupId]);
    expect(await gen(db.pool, "groups", "id", groupId)).toBe(4);
    await db.app.query("update groups set sealed_name = decode('01', 'hex'), created_at = now() where id = $1", [groupId]);
    expect(await gen(db.pool, "groups", "id", groupId)).toBe(4);
  });

  it("a scope's name, mappings and stewards raise its generation, and a deleted group raises the generation of each scope it was mapped to", async () => {
    const scopeId = await newScope();
    const groupId = await insertGroup(db.pool, `g-${randomUUID()}`);
    const personId = await insertBareUser(db.pool, `h-${randomUUID()}`);
    await db.pool.query("update scopes set sealed_name = decode('02', 'hex') where id = $1", [scopeId]);
    await db.pool.query("insert into scope_groups (scope_id, group_id) values ($1, $2)", [scopeId, groupId]);
    await db.pool.query("insert into scope_stewards (scope_id, person_id) values ($1, $2)", [scopeId, personId]);
    await db.pool.query("delete from scope_stewards where scope_id = $1", [scopeId]);
    expect(await gen(db.pool, "scopes", "id", scopeId)).toBe(5);
    await db.pool.query("delete from groups where id = $1", [groupId]);
    expect(await gen(db.pool, "scopes", "id", scopeId)).toBe(6);
  });

  it("an agent's registry fields and grants raise its generation (a registry reset deleting grants on the serving role included); first use does not", async () => {
    const clientId = await newAgent();
    await db.pool.query("update agents set status = 'approved' where client_id = $1", [clientId]);
    await db.pool.query("update agents set redirect_hosts = '{b.example}' where client_id = $1", [clientId]);
    await db.pool.query("insert into agent_grants (client_id, selector, actions, effect) values ($1, 'private', '{read}', 'allow')", [clientId]);
    expect(await gen(db.pool, "agents", "client_id", clientId)).toBe(4);
    await db.app.query("delete from agent_grants where client_id = $1", [clientId]);
    expect(await gen(db.pool, "agents", "client_id", clientId)).toBe(5);
    await db.pool.query("update agents set first_seen_at = now(), status = 'approved' where client_id = $1", [clientId]);
    expect(await gen(db.pool, "agents", "client_id", clientId)).toBe(5);
    // The registry entry itself going takes its grants with it; the trigger on the gone parent changes nothing.
    await db.pool.query("delete from agents where client_id = $1", [clientId]);
  });

  it("the serving role cannot write a mapping or a steward row outside the admin path", async () => {
    const scopeId = await newScope();
    const groupId = await insertGroup(db.pool, `g-${randomUUID()}`);
    // Since Task 10 the app role holds `insert` on the mapping, and a guard trigger refuses it outside an admin action (migration 0068).
    await expect(db.app.query("insert into scope_groups (scope_id, group_id) values ($1, $2)", [scopeId, groupId])).rejects.toThrow(/permission denied|row-level security|only in an admin action/);
    expect(await gen(db.pool, "scopes", "id", scopeId)).toBe(1);
  });

  // The role catalog of the slice 3 admin writes (plan "Admin writes to the authorisation tables only under `witan.admin_action`", Tasks 10 and 11): every
  // right the app role holds on these tables, and the guard trigger on each table it may write only inside an admin action. No `delete` on `scopes`, no
  // `update` on `agent_grants`.
  it("pins the app role's rights on the admin-written tables and their admin action guards", async () => {
    const tables = ["scopes", "scope_groups", "scope_stewards", "agents", "agent_grants", "agent_grants_before_reset"];
    const rights = await db.pool.query<{ t: string; p: string }>(
      "select table_name as t, string_agg(privilege_type, ',' order by privilege_type) as p from information_schema.role_table_grants where grantee = 'witan_app' and table_name = any($1) group by 1 order by 1",
      [tables],
    );
    expect(Object.fromEntries(rights.rows.map((r) => [r.t, r.p]))).toEqual({
      agent_grants: "DELETE,INSERT,SELECT",
      agent_grants_before_reset: "DELETE,INSERT,SELECT",
      agents: "INSERT,SELECT,UPDATE",
      scope_groups: "DELETE,INSERT,SELECT",
      scope_stewards: "DELETE,INSERT,SELECT",
      scopes: "INSERT,SELECT",
    });
    const columns = await db.pool.query<{ c: string }>(
      "select column_name as c from information_schema.column_privileges where grantee = 'witan_app' and table_name = 'scopes' and privilege_type = 'UPDATE' order by 1",
    );
    expect(columns.rows.map((r) => r.c)).toEqual(["generation", "sealed_description", "sealed_name"]);
    const guards = await db.pool.query<{ t: string }>(
      "select tgrelid::regclass::text as t from pg_trigger where tgfoid = 'witan_admin_action_guard'::regproc and not tgisinternal",
    );
    expect(guards.rows.map((r) => r.t).sort()).toEqual(["agent_grants", "scope_groups", "scope_stewards", "scopes"]);
  });
});
