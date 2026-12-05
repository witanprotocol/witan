// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { allRows, firstBadSeq, startAuditForTest, type AuditHarness } from "../helpers/audit.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

describe("the serving roles and the audit_records table (REQ-AUD-024, TC-AUD-003)", () => {
  let k: Keyed;
  let h: AuditHarness;

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });

  it("the app role holds select and insert on audit_records and nothing else; PUBLIC and the indexer hold nothing", async () => {
    const r = await k.db.pool.query<{ grantee: string; priv: string }>(
      `select coalesce((select rolname from pg_roles where oid = a.grantee), 'PUBLIC') as grantee, a.privilege_type as priv
         from pg_class c, aclexplode(c.relacl) a where c.oid = 'public.audit_records'::regclass and a.grantee <> c.relowner order by 1, 2`,
    );
    expect(r.rows).toEqual([
      { grantee: "witan_app", priv: "INSERT" },
      { grantee: "witan_app", priv: "SELECT" },
    ]);
    const cols = await k.db.pool.query("select 1 from pg_attribute t, aclexplode(t.attacl) a where t.attrelid = 'public.audit_records'::regclass");
    expect(cols.rowCount).toBe(0);
    const indexer = await k.db.pool.query<{ ok: boolean }>(
      `select bool_or(has_table_privilege('witan_indexer', 'public.audit_records', p)) as ok from unnest(array['select','insert','update','delete','truncate','references','trigger']) p`,
    );
    expect(indexer.rows[0]?.ok).toBe(false);
  });

  it("the table refuses a row whose refs, attrs, counts or seq cannot be rebuilt (fix round 1 item 1)", async () => {
    const insert = (seq: string, refs: string, attrs: string, counts: string) =>
      k.db.pool.query(
        `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
         values (${seq}, 'o', 1, 't', 'a', 'system', '', '', 'x', $1::jsonb, $2::jsonb, $3::jsonb, '', null, $4)`,
        [refs, attrs, counts, Buffer.alloc(32)],
      );
    const bad: Array<[string, string, string, string, string]> = [
      ["refs an object", "9001", '{"a":1}', "{}", "{}"],
      ["refs not triples", "9002", '[["a","b"]]', "{}", "{}"],
      ["refs with a number", "9003", '[["a",1,"c"]]', "{}", "{}"],
      ["attrs an array", "9004", "[]", "[]", "{}"],
      ["an attr number", "9005", "[]", '{"a":1}', "{}"],
      ["counts a string", "9006", "[]", "{}", '"x"'],
      ["a count string", "9007", "[]", "{}", '{"a":"1"}'],
      ["seq beyond the safe range", "9007199254740993", "[]", "{}", "{}"],
    ];
    for (const [name, seq, refs, attrs, counts] of bad) await expect(insert(seq, refs, attrs, counts), name).rejects.toThrow(/violates check constraint/);
    await expect(insert("9100", '[["person","p","subject"]]', '{"k":"v"}', '{"n":3}')).resolves.toBeDefined();
    await k.db.pool.query("delete from audit_records where seq = 9100");
  });

  it("the table has no row-level security and is not owned by a serving role", async () => {
    const r = await k.db.pool.query<{ rls: boolean; owner: string }>("select relrowsecurity as rls, (select rolname from pg_roles where oid = relowner) as owner from pg_class where oid = 'public.audit_records'::regclass");
    expect(r.rows[0]?.rls).toBe(false);
    expect(["witan_app", "witan_indexer"]).not.toContain(r.rows[0]?.owner);
  });

  it("the app role cannot update, delete, truncate, alter or drop the table", async () => {
    for (const sql of ["update audit_records set actor = 'x'", "delete from audit_records", "truncate audit_records", "alter table audit_records add column x int", "drop table audit_records", "alter table audit_records disable trigger all"]) {
      await expect(k.db.app.query(sql), sql).rejects.toThrow(/permission denied|must be owner/);
    }
  });

  it("the app role can insert a row with a random MAC: the verifier, not the insert, catches it", async () => {
    const before = (await allRows(k.db.pool)).length;
    await k.db.app.query(
      `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
       values ($1, $2, 1, '2026-12-03T10:00:00.000Z', 'act_forged', 'system', '', '', 'audit.start', '[]', '{}', '{}', '', null, $3)`,
      [before + 1, k.keys.currentOrgId, randomBytes(32)],
    );
    expect(firstBadSeq(await allRows(k.db.pool), k)).toBe(before + 1);
    await k.db.pool.query("delete from audit_records where seq = $1", [before + 1]);
  });

  it("the roles that can log in for storage are exactly witan_app and witan_indexer (the keyring ones aside)", async () => {
    const r = await k.db.pool.query<{ rolname: string }>("select rolname from pg_roles where rolname like 'witan\\_%' and rolcanlogin order by 1");
    expect(r.rows.map((x) => x.rolname).filter((n) => !n.includes("keyring"))).toEqual(["witan_app", "witan_indexer"]);
  });
});
