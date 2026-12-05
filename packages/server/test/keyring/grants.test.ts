// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import pg from "pg";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

/** The keyring grants are exact (Task 1): a catalog test pins them for the app role, the rebuild's keyring role and PUBLIC. */
describe("keyring grants", () => {
  let db: TestDb;
  let ring: pg.Client;

  beforeAll(async () => {
    db = await startTestDb();
    ring = new pg.Client({ connectionString: db.cfg.keyringDatabaseUrl });
    await ring.connect();
  });
  afterAll(async () => {
    await ring.end();
    await db.stop();
  });

  async function grantsOf(role: string): Promise<string[]> {
    const grantee = role === "PUBLIC" ? "0" : "(select oid from pg_roles where rolname = $1)";
    const params = role === "PUBLIC" ? [] : [role];
    const tables = await ring.query<{ g: string }>(
      `select c.relname || ' ' || a.privilege_type as g
         from pg_class c, aclexplode(c.relacl) a
        where c.relnamespace = 'public'::regnamespace and c.relkind = 'r' and a.grantee = ${grantee}`,
      params,
    );
    const columns = await ring.query<{ g: string }>(
      `select c.relname || '.' || t.attname || ' ' || a.privilege_type as g
         from pg_class c join pg_attribute t on t.attrelid = c.oid, aclexplode(t.attacl) a
        where c.relnamespace = 'public'::regnamespace and a.grantee = ${grantee}`,
      params,
    );
    return [...tables.rows, ...columns.rows].map((r) => r.g).sort();
  }

  it("the app role has exactly its listed privileges", async () => {
    expect(await grantsOf("witan_app")).toEqual(
      [
        "org_keys SELECT",
        "audit_epochs SELECT",
        "audit_start_marker SELECT",
        "audit_chain_floor SELECT",
        "shared_epochs SELECT",
        "person_keys SELECT",
        "item_data_keys SELECT",
        "signing_keys SELECT",
        "person_keys INSERT",
        "item_data_keys INSERT",
        "signing_keys INSERT",
        "key_log INSERT",
        "item_data_keys DELETE",
        "person_keys.wrap_count UPDATE",
        "shared_epochs.wrap_count UPDATE",
        "item_data_keys.created_at UPDATE",
        "signing_keys.state UPDATE",
        "signing_keys.sealed_private UPDATE",
        "signing_keys.retired_at UPDATE",
        "signing_keys.private_destroyed_at UPDATE",
      ].sort(),
    );
  });

  it("the rebuild's keyring role reads wrapped keys and logs, and nothing else", async () => {
    expect(await grantsOf("witan_keyring_indexer")).toEqual(
      ["item_data_keys SELECT", "person_keys SELECT", "shared_epochs SELECT", "key_log INSERT"].sort(),
    );
  });

  it("nothing is granted to PUBLIC, and key_log is insert-only for every role", async () => {
    expect(await grantsOf("PUBLIC")).toEqual([]);
    for (const role of ["witan_app", "witan_keyring_indexer"]) {
      const g = (await grantsOf(role)).filter((x) => x.startsWith("key_log "));
      expect(g).toEqual(["key_log INSERT"]);
    }
  });

  it("neither role is a superuser or bypasses row-level security", async () => {
    const { rows } = await ring.query<{ rolname: string; rolsuper: boolean; rolbypassrls: boolean }>(
      "select rolname, rolsuper, rolbypassrls from pg_roles where rolname in ('witan_app', 'witan_keyring_indexer')",
    );
    expect(rows).toHaveLength(2);
    for (const r of rows) expect(r.rolsuper || r.rolbypassrls).toBe(false);
  });
});
