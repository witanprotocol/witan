// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `witan maintain` (REQ-CRYPT-056; STAGE5-4A): a deleted key and a deleted word leave the files of both databases, and exit status 0 means that was proven.
import { readdirSync } from "node:fs";
import { runner } from "node-pg-migrate";
import pg from "pg";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { takeRestoreLock } from "../../src/audit/serving-lock.js";
import { takeBackupLock } from "../../src/backup/lock.js";
import { systemClock } from "../../src/clock.js";
import { ITEM_SCHEMAS, ITEM_TABLES, keyringTables, runMaintainCli, sampledColumns, type MaintainDeps } from "../../src/cli/maintain.js";
import { loadConfig, type Config } from "../../src/config.js";
import { runMigrations } from "../../src/db/migrate.js";
import { rewriteProven } from "../../src/upgrade/physical.js";
import { PGVECTOR_IMAGE, PGVECTOR_PG17_IMAGE, startPostgres } from "../helpers/db.js";
import { APP_TEST_PASSWORD, INDEXER_TEST_PASSWORD, startTestDb, type TestDb } from "../helpers/testdb.js";

const QUICK = { lockTimeoutMs: 300, attempts: 2, pauseMs: 200 };

async function maintain(cfg: Config, rewrite: MaintainDeps["rewrite"] = QUICK): Promise<{ code: number; text: string }> {
  const out: string[] = [];
  const code = await runMaintainCli([], { cfg, clock: systemClock, out: (m) => out.push(m), err: (m) => out.push(m), rewrite });
  return { code, text: out.join("\n") };
}

/** Every column of both databases that can hold a key, sealed content or words, as `table.column`. */
async function contentColumns(db: Pick<pg.Pool, "query">, schemas: readonly string[]): Promise<string[]> {
  const { rows } = await db.query<{ c: string }>(
    `select n.nspname || '.' || c.relname || '.' || a.attname as c
       from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace join pg_type t on t.oid = a.atttypid
      where n.nspname = any ($1) and c.relkind in ('r', 'p') and a.attnum > 0 and not a.attisdropped and t.typname in ('bytea', 'tsvector', 'vector')`,
    [schemas],
  );
  return rows.map((r) => r.c);
}

/** Why the deleted rows of a table are left to the ordinary VACUUM. A new column with sealed or word content must be added here, or its table to `ITEM_TABLES`. */
const ITEM_LEFT: Record<string, string> = {
  "public.item_versions.body": "sealed under a data key; the key is destroyed with the note, and the keyring is cleaned",
  "public.account_records.sealed": "sealed under the person key, which is destroyed with the person",
  "public.groups.sealed_name": "the name of a group, sealed under the org key; no key, note text or search word",
  "public.scopes.sealed_name": "as the name of a group",
  "public.scopes.sealed_description": "as the name of a group",
  "public.audit_records.detail": "the audit log deletes no row",
  "public.audit_records.mac": "a MAC",
  "public.admin_forms.token_hash": "a hash of a random value that ends within the hour",
  "public.read_log_state.marker": "a random value that opens nothing",
  "readlog.marker.marker": "a random value that opens nothing",
};
/** The keyring tables that are not cleaned: nothing secret is ever deleted from them. */
const KEYRING_LEFT: Record<string, string> = {
  audit_epochs: "versions and times",
  shared_epochs: "versions and counts",
  key_log: "deletes no row; key IDs and times",
  credential_entries_ready: "a marker",
  sealed_directory_marker: "a marker",
  pgmigrations_keyring: "names of migrations",
};

describe.each([
  ["PostgreSQL 18", PGVECTOR_IMAGE],
  ["PostgreSQL 17", PGVECTOR_PG17_IMAGE],
])("witan maintain clears the files on %s", (_name, image) => {
  let db: TestDb;
  let ring: pg.Pool;
  beforeAll(async () => {
    db = await startTestDb({}, { image });
    ring = new pg.Pool({ connectionString: db.cfg.keyringDatabaseUrl, max: 3 });
    ring.on("error", () => undefined);
  });
  afterAll(async () => {
    await ring?.end();
    await db?.stop();
  });

  /** Which files of the databases (not the WAL) hold the text, once every changed page is written; an unlogged table's pages only leave memory when they are evicted. */
  async function filesWith(text: string, folder: "base" | "pg_wal" = "base"): Promise<string[]> {
    for (const d of [db.pool, ring]) {
      await d.query("create extension if not exists pg_buffercache");
      await d.query("checkpoint");
      await d.query("select count(pg_buffercache_evict(bufferid)) from pg_buffercache where reldatabase = (select oid from pg_database where datname = current_database())");
    }
    const r = await db.container.exec(["sh", "-c", `grep -rla '${text}' "$PGDATA/${folder}" || true`]);
    return r.output.split("\n").filter((l) => l.includes(`/${folder}/`));
  }

  it("a deleted key, a deleted word and their planner statistics are gone from the tables, TOAST, indexes and catalogs", async () => {
    const wrap = "insert into item_data_keys (dek_id, wrap_kind, wrapped, key_ref, aad_layout, writer_handle, scope_id, status_class, target_scope_id)";
    // As a database that kept statistics: the wrapped keys of all rows are copied to `pg_statistic`.
    await ring.query("alter table item_data_keys alter column wrapped set statistics 100");
    await ring.query(`${wrap} select 'dk_' || g, 'person', convert_to('KEYMARK' || g, 'UTF8'), 1, 1, 'w', 's', 'private', '' from generate_series(1, 5) g`);
    await ring.query("analyze item_data_keys");
    expect((await filesWith("KEYMARK5")).length, "the table and the statistics").toBeGreaterThanOrEqual(2);
    await ring.query("alter table item_data_keys alter column wrapped set statistics 0, alter column wrapped type bytea");
    await db.pool.query("insert into search.entries (version_id, tsv, embedding) values ('v-gone', to_tsvector('simple', 'wordmark'), '[1,2,3]'), ('v-stays', to_tsvector('simple', 'stayword'), '[1,2,3]')");
    // Too large for its page, and random, so it goes to the TOAST table as it is.
    await db.pool.query(
      `insert into search.entries (version_id, tsv, embedding)
       select 'v-large', to_tsvector('simple', 'toastmark ' || string_agg(md5(random()::text), ' ')), '[1,2,3]' from generate_series(1, 3000)`,
    );
    await ring.query("delete from item_data_keys where dek_id <> 'dk_3'");
    await db.pool.query("delete from search.entries where version_id <> 'v-stays'");
    expect(await filesWith("KEYMARK5")).not.toEqual([]);
    expect(await filesWith("wordmark")).not.toEqual([]);
    expect(await filesWith("KEYMARK5", "pg_wal")).not.toEqual([]);

    const r = await maintain(db.cfg);
    expect(r.text).toContain("done: no deleted key, note text or search word is left");
    expect(r.code).toBe(0);
    for (const gone of ["KEYMARK5", "KEYMARK1", "wordmark", "toastmark"]) expect(await filesWith(gone), gone).toEqual([]);
    expect(await filesWith("KEYMARK5", "pg_wal"), "the few old WAL files of a small database are written over").toEqual([]);
    expect(await filesWith("stayword")).not.toEqual([]);
    expect((await ring.query("select dek_id from item_data_keys")).rows).toEqual([{ dek_id: "dk_3" }]);
    const { rows } = await db.pool.query<{ age: number }>("select extract(epoch from now() - proven_at)::float as age from storage_maintenance");
    expect(rows[0]!.age).toBeLessThan(60);
  });
});

describe("witan maintain", () => {
  let db: TestDb;
  let ring: pg.Pool;
  const open: pg.Client[] = [];
  beforeAll(async () => {
    db = await startTestDb();
    ring = new pg.Pool({ connectionString: db.cfg.keyringDatabaseUrl, max: 3 });
    ring.on("error", () => undefined);
  });
  afterEach(async () => {
    await Promise.all(open.splice(0).map((c) => c.end().catch(() => undefined)));
  });
  afterAll(async () => {
    await ring?.end();
    await db?.stop();
  });
  /** A session of somebody else, with an open transaction in which it ran `sql`. */
  async function session(url: string, sql: string): Promise<pg.Client> {
    const c = new pg.Client({ connectionString: url, application_name: "somebody" });
    open.push(c);
    await c.connect();
    await c.query("begin isolation level repeatable read");
    await c.query(sql);
    return c;
  }
  const provenAt = async (): Promise<unknown> => (await db.pool.query("select proven_at from storage_maintenance")).rows[0];

  it("no column with a key, sealed content or words has planner statistics, in either database", async () => {
    expect(await contentColumns(ring, ["public"])).toContain("public.item_data_keys.wrapped");
    expect(await sampledColumns(ring, ["public"])).toEqual([]);
    expect(await sampledColumns(db.pool, ITEM_SCHEMAS)).toEqual([]);
  });

  it("every item store table with sealed content or words is cleaned or has a reason not to be", async () => {
    const decided = (c: string): boolean => ITEM_TABLES.some((t) => c.startsWith(`${t}.`)) || Object.hasOwn(ITEM_LEFT, c);
    expect((await contentColumns(db.pool, ITEM_SCHEMAS)).filter((c) => !decided(c))).toEqual([]);
  });

  it("every keyring table is cleaned or has a reason not to be", async () => {
    const all = (await ring.query<{ t: string }>("select relname::text as t from pg_class where relnamespace = 'public'::regnamespace and relkind in ('r', 'p') order by 1")).rows.map((r) => r.t);
    const cleaned = (await keyringTables(ring)).map((t) => t.replace("public.", ""));
    expect(cleaned).toEqual(expect.arrayContaining(["builtin_lookup", "item_data_keys", "org_keys", "person_keys", "record_floors", "signing_keys"]));
    expect(all.filter((t) => !cleaned.includes(t) && !Object.hasOwn(KEYRING_LEFT, t))).toEqual([]);
  });

  it("autovacuum frees a single removed row of the search index and of the tables whose keys are deleted", async () => {
    const settings = async (d: pg.Pool, t: string): Promise<string[]> => (await d.query<{ o: string[] | null }>("select reloptions as o from pg_class where oid = to_regclass($1)", [t])).rows[0]?.o ?? [];
    const want = ["autovacuum_vacuum_threshold=0", "autovacuum_vacuum_scale_factor=0", "vacuum_index_cleanup=on"];
    expect(await settings(db.pool, "search.entries")).toEqual(want);
    for (const t of ["item_data_keys", "person_keys", "signing_keys", "builtin_lookup", "record_floors"]) expect(await settings(ring, t), t).toEqual(want);
  });

  it("gives up a lock it does not get, says who has the table, and readers go on", async () => {
    const before = await provenAt();
    await session(db.cfg.keyringDatabaseUrl, "select 1 from item_data_keys");
    const running = maintain(db.cfg, { lockTimeoutMs: 400, attempts: 3, pauseMs: 300 });
    let slowest = 0;
    let ended = false;
    void running.finally(() => (ended = true)).catch(() => undefined);
    while (!ended) {
      const t = performance.now();
      await ring.query("select 1 from item_data_keys limit 1");
      slowest = Math.max(slowest, performance.now() - t);
      await new Promise((r) => setTimeout(r, 20));
    }
    const r = await running;
    expect(r.code).toBe(1);
    expect(r.text).toMatch(/not clean: keyring: public\.item_data_keys: it stays in use by the session with pid \d+ \(somebody\)/);
    expect(r.text).not.toMatch(/person_keys: |done/);
    expect(slowest).toBeLessThan(2_000);
    expect(await provenAt()).toEqual(before);
  });

  it("tries again: a transaction that ends in time does not fail the run", async () => {
    const c = await session(db.cfg.databaseUrl, "select 1 from search.entries");
    setTimeout(() => void c.query("commit").catch(() => undefined), 600);
    expect((await maintain(db.cfg, { lockTimeoutMs: 300, attempts: 10, pauseMs: 200 })).code).toBe(0);
  });

  it("a kept row is no proof: a snapshot from before the delete fails the run, and is named", async () => {
    await ring.query("insert into record_floors (person_handle, floor) values ('p', 1)");
    await session(db.cfg.keyringDatabaseUrl, "select 1");
    await ring.query("delete from record_floors where person_handle = 'p'");
    const r = await maintain(db.cfg);
    expect(r.code).toBe(1);
    expect(r.text).toMatch(/record_floors: deleted rows are still there, because the session with pid \d+ \(somebody\) can still see them/);
    await Promise.all(open.splice(0).map((c) => c.end()));
    expect((await maintain(db.cfg)).code).toBe(0);
  });

  it("an answer without the count of kept rows is no proof", async () => {
    const r = await maintain(db.cfg, { ...QUICK, notice: () => ({ detail: "0 tote Zeilenversionen" }) });
    expect(r.code).toBe(1);
    expect(r.text).toContain("because PostgreSQL answers in another language");
  });

  it("a table that was not written again is no proof", async () => {
    await db.pool.query("create role nobody_owner login password 'x'");
    const url = new URL(db.cfg.databaseUrl);
    url.username = "nobody_owner";
    url.password = "x";
    const other = new pg.Pool({ connectionString: url.toString(), max: 2 });
    try {
      expect(await rewriteProven(other, ["public.org"], QUICK)).toEqual([expect.stringContaining("public.org: it was not written again")]);
    } finally {
      await other.end();
    }
  });

  it("never runs beside a backup, a restore or a load, and they not beside it", async () => {
    const restore = await takeRestoreLock(db.cfg.databaseUrl);
    await expect(maintain(db.cfg)).rejects.toThrow("a restore is running");
    await restore?.release();
    const backup = await takeBackupLock(db.cfg.databaseUrl, "witan-backup");
    await expect(maintain(db.cfg)).rejects.toThrow("another backup or `witan maintain` is running");
    await backup.end();

    await session(db.cfg.keyringDatabaseUrl, "select 1 from person_keys");
    const running = maintain(db.cfg, { lockTimeoutMs: 1_000, attempts: 2, pauseMs: 500 });
    await expect.poll(async () => (await db.pool.query("select 1 from pg_stat_activity where application_name = 'witan-maintain' and query like 'vacuum%'")).rowCount, { timeout: 10_000 }).toBeGreaterThan(0);
    expect(await takeRestoreLock(db.cfg.databaseUrl)).toBeNull();
    await expect(takeBackupLock(db.cfg.databaseUrl, "witan-backup")).rejects.toThrow("another backup or `witan maintain` is running");
    await running;
  });

  it("refuses before it locks anything when a column still has statistics, with the statement that ends them", async () => {
    await ring.query("create table later (k bytea)");
    await expect(maintain(db.cfg)).rejects.toThrow("alter table public.later alter column k set statistics 0, alter column k type bytea;");
    await ring.query("drop table later");
  });

  it("takes no arguments", async () => {
    const err: string[] = [];
    expect(await runMaintainCli(["--now"], { cfg: db.cfg, clock: systemClock, out: () => undefined, err: (m) => err.push(m) })).toBe(64);
    expect(err).toEqual(["usage: witan maintain"]);
  });
});

describe("the upgrade of a database of 0.1.0-alpha.3", () => {
  it("removes the statistics that ANALYZE kept of keys and sealed content, and keeps the rows", async () => {
    const container = await startPostgres();
    try {
      const ringUrl = new URL(container.getConnectionUri());
      ringUrl.pathname = "/witan_keyring";
      const cfg = loadConfig({
        WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
        DATABASE_URL: container.getConnectionUri(),
        WITAN_KEYRING_DATABASE_URL: ringUrl.toString(),
        WITAN_APP_DB_PASSWORD: APP_TEST_PASSWORD,
        WITAN_INDEXER_DB_PASSWORD: INDEXER_TEST_PASSWORD,
      });
      const items = new pg.Pool({ connectionString: cfg.databaseUrl, max: 2 });
      await items.query("create database witan_keyring");
      const ring = new pg.Pool({ connectionString: cfg.keyringDatabaseUrl, max: 2 });
      try {
        for (const [databaseUrl, folder, migrationsTable, last] of [
          [cfg.databaseUrl, "migrations", "pgmigrations", "0082"],
          [cfg.keyringDatabaseUrl, "migrations-keyring", "pgmigrations_keyring", "0010"],
        ] as const) {
          const dir = new URL(`../../${folder}`, import.meta.url).pathname;
          const count = readdirSync(dir).filter((f) => /^\d{4}_/.test(f) && f.slice(0, 4) <= last).length;
          await runner({ databaseUrl, dir, direction: "up", migrationsTable, count, log: () => undefined });
        }
        await ring.query(
          `insert into item_data_keys (dek_id, wrap_kind, wrapped, key_ref, aad_layout, writer_handle, scope_id, status_class, target_scope_id)
           select 'dk_' || g, 'person', convert_to('KEY' || g, 'UTF8'), 1, 1, 'w', 's', 'private', '' from generate_series(1, 50) g`,
        );
        await items.query("insert into groups (sealed_name) select convert_to('NAME' || g, 'UTF8') from generate_series(1, 50) g");
        await ring.query("analyze");
        await items.query("analyze");
        const kept = async (d: pg.Pool): Promise<string[]> =>
          (await d.query<{ c: string }>("select s.tablename || '.' || s.attname as c from pg_stats s join pg_attribute a on a.attrelid = format('%I.%I', s.schemaname, s.tablename)::regclass and a.attname = s.attname where s.schemaname = 'public' and a.atttypid = 'bytea'::regtype")).rows.map((r) => r.c);
        expect(await kept(ring)).toContain("item_data_keys.wrapped");
        expect(await kept(items)).toContain("groups.sealed_name");

        const triggers = async (): Promise<unknown[]> => (await items.query("select tgrelid::regclass::text as t, pg_get_triggerdef(oid) as d, tgenabled from pg_trigger where not tgisinternal and tgrelid in ('groups'::regclass, 'scopes'::regclass) order by 1, 2")).rows;
        const before = await triggers();
        expect(before.length).toBeGreaterThan(0);

        await runMigrations(cfg);
        expect(await triggers()).toEqual(before);
        await ring.query("analyze");
        await items.query("analyze");
        expect(await kept(ring)).toEqual([]);
        expect(await kept(items)).toEqual([]);
        expect((await ring.query("select count(*)::int as n from item_data_keys")).rows[0].n).toBe(50);
        expect((await maintain(cfg)).code).toBe(0);
      } finally {
        await ring.end();
        await items.end();
      }
    } finally {
      await container.stop();
    }
  });
});
