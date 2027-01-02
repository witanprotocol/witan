// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `witan maintain` (REQ-CRYPT-056; STAGE5-4A): a deleted key and a deleted word leave the files of both databases, and exit status 0 means that was proven.
import { execFileSync, spawn } from "node:child_process";
import { readdirSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { runner } from "node-pg-migrate";
import pg from "pg";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { takeRestoreLock } from "../../src/audit/serving-lock.js";
import { takeBackupLock } from "../../src/backup/lock.js";
import { BackupError } from "../../src/backup/seal.js";
import { systemClock } from "../../src/clock.js";
import { ITEM_SCHEMAS, ITEM_TABLES, keyringTables, runMaintainCli, sampledColumns, spaceNeeded, spaceTried, spaceWritten, type MaintainDeps } from "../../src/cli/maintain.js";
import { loadConfig, type Config } from "../../src/config.js";
import { runKeyringMigrations, runMigrations } from "../../src/db/migrate.js";
import { relationSizes, rewriteProven } from "../../src/upgrade/physical.js";
import { PGVECTOR_IMAGE, PGVECTOR_PG17_IMAGE, startPostgres } from "../helpers/db.js";
import { APP_TEST_PASSWORD, INDEXER_TEST_PASSWORD, startTestDb, type TestDb } from "../helpers/testdb.js";

const QUICK = { lockTimeoutMs: 300, attempts: 2, pauseMs: 200 };

async function maintain(cfg: Config, rewrite: MaintainDeps["rewrite"] = QUICK): Promise<{ code: number; text: string }> {
  const out: string[] = [];
  const code = await runMaintainCli([], { cfg: () => cfg, clock: systemClock, out: (m) => out.push(m), err: (m) => out.push(m), rewrite, looksApartMs: 200 });
  return { code, text: out.join("\n") };
}

/** Ends the session that holds the locks of the running command. */
const endLockSession = (db: Pick<pg.Pool, "query">): Promise<unknown> =>
  db.query("select pg_terminate_backend(l.pid) from pg_locks l join pg_stat_activity a using (pid) where l.locktype = 'advisory' and a.application_name = 'witan-maintain'");

/** Every column of a database, in any schema, that can hold a key, sealed content or words, as `table.column`. */
async function contentColumns(db: Pick<pg.Pool, "query">): Promise<string[]> {
  const { rows } = await db.query<{ c: string }>(
    `select n.nspname || '.' || c.relname || '.' || a.attname as c
       from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace join pg_type t on t.oid = a.atttypid
      where n.nspname !~ '^pg_' and n.nspname <> 'information_schema' and c.relkind in ('r', 'p') and a.attnum > 0 and not a.attisdropped and t.typname in ('bytea', 'tsvector', 'vector')`,
  );
  return rows.map((r) => r.c);
}

/** Why the deleted rows of a table are left to the ordinary VACUUM. A new column with sealed or word content must be added here, or its table to `ITEM_TABLES`. */
const ITEM_LEFT: Record<string, string> = {
  "public.item_versions.body": "sealed under a data key; the key is destroyed with the note, and the keyring is cleaned",
  "public.account_records.sealed": "sealed under the person key, which is destroyed with the person; an earlier value of a person who is still there stays, and the guide says so",
  "public.groups.sealed_name": "the name of a group: data of the organisation, not promised to be gone; the guide says so",
  "public.scopes.sealed_name": "as the name of a group",
  "public.scopes.sealed_description": "as the name of a group",
  "public.audit_records.detail": "the audit log deletes no row",
  "public.audit_records.mac": "a MAC",
  "public.admin_forms.token_hash": "a hash of a random value that ends within the hour",
  "public.delete_links.link_hash": "a hash of a random value that ends within the hour; the rest of the row is IDs and times",
  "public.read_log_state.marker": "a random value that opens nothing",
  "readlog.marker.marker": "a random value that opens nothing",
};
/** The keyring tables that are not cleaned: nothing secret is ever deleted from them. */
const KEYRING_LEFT: Record<string, string> = {
  audit_epochs: "versions and times",
  shared_epochs: "versions and counts",
  key_log: "deletes no row; key IDs and times",
  credential_entries_ready: "a marker",
  erasure_log: "the list of deletes: IDs, handles and times, kept for the life of the deployment; it deletes no row",
  keyring_restores: "action IDs, times and counts of each restore; it deletes no row",
  restore_open: "the time of a backup and the command that loads it, while a restore is open; no key and no name of a person",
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
    surviveLostConnections(ring);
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
    // The read audit: a record past its retention, and the key of its week.
    await ring.query("insert into read_audit_period_keys (key_id, week, wrapped, epoch, use_count) values ('rk_gone', '2026-01-05', 'WEEKMARK', 1, 1)");
    await ring.query("delete from read_audit_period_keys");
    await db.pool.query("insert into read_audit (record_id, person_handle, day, key_id, sealed) values ('ra_' || repeat('a', 26), repeat('p', 26), '2026-01-05', 'rk_' || repeat('a', 26), 'READMARK')");
    await db.pool.query("delete from read_audit");
    // Which note was built on which (IDs only), with the copy that is kept for a day after a delete.
    await db.pool.query(
      `begin;
       set local session_replication_role = replica; -- no note is needed for the rows
       insert into version_sources (version_id, source_version_id, recorded_scope_id, kind) values ('iv_built', 'SOURCEMARK', 'sc', 'observed');
       insert into erased_sources (version_id, source_version_id, recorded_scope_id, kind) values ('iv_built', 'COPYMARK', 'sc', 'observed');
       commit`,
    );
    for (const t of ["version_sources", "erased_sources"]) await db.pool.query(`delete from ${t}`);
    expect(await filesWith("KEYMARK5")).not.toEqual([]);
    for (const there of ["WEEKMARK", "READMARK", "SOURCEMARK", "COPYMARK"]) expect(await filesWith(there), there).not.toEqual([]);
    expect(await filesWith("wordmark")).not.toEqual([]);
    expect(await filesWith("KEYMARK5", "pg_wal")).not.toEqual([]);

    const r = await maintain(db.cfg);
    expect(r.text).toMatch(/done: no key, note text or search word that was deleted before \d{4}-\S+Z is left/);
    expect(r.code).toBe(0);
    for (const gone of ["KEYMARK5", "KEYMARK1", "wordmark", "toastmark", "WEEKMARK", "READMARK", "SOURCEMARK", "COPYMARK"]) expect(await filesWith(gone), gone).toEqual([]);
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
    surviveLostConnections(ring);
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
  const node = async (table: string): Promise<string> => (await ring.query<{ n: string }>("select pg_relation_filenode($1::regclass)::text as n", [table])).rows[0]!.n;
  const provenAt = async (): Promise<unknown> => (await db.pool.query("select proven_at from storage_maintenance")).rows[0];

  it("no column with a key, sealed content or words has planner statistics, in either database", async () => {
    expect(await contentColumns(ring)).toContain("public.item_data_keys.wrapped");
    expect(await sampledColumns(ring, ["public"])).toEqual([]);
    expect(await sampledColumns(db.pool, ITEM_SCHEMAS)).toEqual([]);
  });

  it("every item store table with sealed content or words is cleaned or has a reason not to be", async () => {
    const decided = (c: string): boolean => ITEM_TABLES.some((t) => c.startsWith(`${t}.`)) || Object.hasOwn(ITEM_LEFT, c);
    expect((await contentColumns(db.pool)).filter((c) => !decided(c))).toEqual([]);
  });

  it("every keyring table is cleaned or has a reason not to be", async () => {
    const all = (await ring.query<{ t: string }>("select replace(oid::regclass::text, 'public.', '') as t from pg_class where relnamespace::regnamespace::text !~ '^(pg_|information_schema$)' and relkind in ('r', 'p') order by 1")).rows.map((r) => r.t);
    const cleaned = (await keyringTables(ring)).map((t) => t.replace("public.", ""));
    expect(cleaned).toEqual(expect.arrayContaining(["builtin_lookup", "item_data_keys", "org_keys", "person_keys", "read_audit_period_keys", "record_floors", "signing_keys"]));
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
    const signingKeys = await node("signing_keys");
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
    expect(await node("signing_keys"), "the tables after it are done").not.toBe(signingKeys);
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
    surviveLostConnections(other);
    try {
      const unproven: string[] = [];
      await rewriteProven(other, ["public.org"], QUICK, { unproven: (why) => unproven.push(why) });
      expect(unproven).toEqual([expect.stringContaining("public.org: it was not written again")]);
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

  it("the stored time is the start: a key deleted during the run, after its table was written again, is later", async () => {
    await ring.query("insert into record_floors (person_handle, floor) values ('late', 1)");
    const c = await session(db.cfg.databaseUrl, "select 1 from search.entries");
    const written = await node("record_floors");
    const running = maintain(db.cfg, { lockTimeoutMs: 300, attempts: 30, pauseMs: 100 });
    await expect.poll(() => node("record_floors"), { timeout: 10_000 }).not.toBe(written);
    const deleted = new Date();
    await ring.query("delete from record_floors where person_handle = 'late'");
    await c.query("commit");
    const r = await running;
    expect(r.code).toBe(0);
    const { proven_at } = (await provenAt()) as { proven_at: Date };
    expect(proven_at.getTime()).toBeLessThan(deleted.getTime());
    expect(r.text).toContain(`deleted before ${proven_at.toISOString()} is left`);
  });

  it.each([
    ["a snapshot in the same database", (cfg: Config) => cfg.keyringDatabaseUrl, "select 1"],
    ["an open write in the other database", (cfg: Config) => cfg.databaseUrl, "select pg_current_xact_id()"],
  ])("rows kept by %s: writes the table again only when nothing holds them any more, and then ends with 0", async (_name, url, sql) => {
    await ring.query("insert into record_floors (person_handle, floor) values ('q', 1)");
    const c = await session(url(db.cfg), sql);
    await ring.query("delete from record_floors where person_handle = 'q'");
    let writes = 0;
    const count = (n: { detail?: string | undefined }): typeof n => {
      if (/^[1-9]\d* dead row versions cannot be removed yet\./.test(n.detail ?? "")) writes += 1;
      return n;
    };
    setTimeout(() => void c.query("commit").catch(() => undefined), 1_000);
    const r = await maintain(db.cfg, { lockTimeoutMs: 300, attempts: 60, pauseMs: 100, notice: count });
    expect(r.code).toBe(0);
    expect(writes, "one write beside the open transaction").toBe(1);
  });

  it("stops at the next table when the connection that holds the locks ends", async () => {
    const before = await provenAt();
    await session(db.cfg.keyringDatabaseUrl, "select 1 from item_data_keys");
    const signingKeys = await node("signing_keys");
    const running = maintain(db.cfg, { lockTimeoutMs: 500, attempts: 3, pauseMs: 200 }).catch((e: unknown) => e as Error);
    await expect.poll(async () => (await ring.query("select 1 from pg_stat_activity where query like 'vacuum%item_data_keys' and wait_event_type = 'Lock'")).rowCount, { timeout: 10_000 }).toBeGreaterThan(0);
    await endLockSession(db.pool);
    expect(((await running) as Error).message).toContain("the connection that keeps a backup and a restore away ended");
    expect(await node("signing_keys")).toBe(signingKeys);
    expect(await provenAt()).toEqual(before);
  });

  it("stores no time when the locks are lost after the last table", async () => {
    const before = await provenAt();
    const cfg = db.cfg;
    let done = 0;
    const running = runMaintainCli([], {
      cfg: () => cfg,
      clock: systemClock,
      out: (m) => {
        if (m.startsWith("item store: ")) done += 1;
      },
      err: () => undefined,
      rewrite: QUICK,
      looksApartMs: 3_000,
    }).catch((e: unknown) => e as Error);
    // A table that is being created is a file that no table owns yet, so the run takes its second look, 3 s later.
    const c = await session(cfg.databaseUrl, "create table pending_table as select 1 as x");
    await expect.poll(() => done, { timeout: 20_000 }).toBe(1);
    await endLockSession(db.pool);
    await c.query("commit");
    expect(((await running) as Error).message).toContain("the connection that keeps a backup and a restore away ended");
    expect(await provenAt()).toEqual(before);
    await db.pool.query("drop table pending_table");
  });

  it("a connection that ends in the pause between two attempts ends the run with a sentence, after what was found", async () => {
    await session(db.cfg.keyringDatabaseUrl, "select 1 from audit_chain_floor; select 1 from item_data_keys");
    const lines: string[] = [];
    const running = runMaintainCli([], { cfg: () => db.cfg, clock: systemClock, out: (m) => lines.push(m), err: (m) => lines.push(m), rewrite: { lockTimeoutMs: 200, attempts: 3, pauseMs: 1_000 } }).catch((e: unknown) => e as Error);
    const idle = "select pid from pg_stat_activity where application_name = 'witan-maintain' and query = 'vacuum (full, verbose) public.item_data_keys' and state = 'idle'";
    await expect.poll(async () => (await ring.query(idle)).rowCount, { timeout: 20_000, interval: 20 }).toBe(1);
    await ring.query(`select pg_terminate_backend(pid) from (${idle}) s`);
    expect(((await running) as Error).message).toBe("keyring: public.item_data_keys: the connection to the database ended. Look in the log of the database, then run this again");
    expect(lines.join("\n")).toContain("not clean: keyring: public.audit_chain_floor: it stays in use by");
  });

  /** Runs `during` while every rewrite of `record_floors` is stopped with the error `code`. */
  async function brokenTable(code: string, during: () => Promise<void>): Promise<void> {
    const body = (then: string): string => `create or replace function broken(t text) returns text immutable language plpgsql as $$ begin ${then} return t; end $$`;
    await ring.query(body(""));
    await ring.query("insert into record_floors (person_handle, floor) values ('secretvalue', 1)");
    await ring.query("create index broken_index on record_floors (broken(person_handle))");
    await ring.query(body(`raise exception 'the value is %', t using errcode = '${code}';`));
    try {
      await during();
    } finally {
      await ring.query("drop index broken_index; drop function broken; delete from record_floors where person_handle = 'secretvalue'");
    }
  }

  it("an error at one table becomes a sentence without the message of PostgreSQL, and the others go on", async () => {
    await brokenTable("XX001", async () => {
      const signingKeys = await node("signing_keys");
      const r = await maintain(db.cfg);
      expect(r.code).toBe(1);
      expect(r.text).toMatch(/record_floors: PostgreSQL stopped the rewrite \(db_XX001\)/);
      expect(r.text).not.toContain("secretvalue");
      expect(r.text).toContain("item store: 4 tables and the planner statistics written again");
      expect(await node("signing_keys")).not.toBe(signingKeys);
    });
  });

  it.each([
    ["a full disk", "53100", "no space is left on the disk of the database, so the tables after it were not written. Free at least two times the size of this table and some reserve there, then run this again"],
    ["an error of the disk", "58030", "the disk of the database reports an error, so the tables after it were not written. Check the disk before you run this again"],
  ])("%s ends the run: more writes on that disk can stop the database", async (_name, code, sentence) => {
    await brokenTable(code, async () => {
      const before = await provenAt();
      const nodes = async (): Promise<unknown> => [await node("signing_keys"), (await db.pool.query("select pg_relation_filenode('search.entries') as n")).rows];
      const later = await nodes();
      await expect(maintain(db.cfg)).rejects.toThrow(new BackupError(`keyring: public.record_floors: ${sentence}`));
      expect(await nodes()).toEqual(later);
      expect(await provenAt()).toEqual(before);
    });
  });

  it("says before the first rewrite how much free space it needs: the largest table twice, or the log of all of them, and a reserve", async () => {
    const mb = 1024 * 1024;
    expect(spaceWritten([{ bytes: 100 * mb, logged: true, unmarked: 0 }, { bytes: 10 * mb, logged: true, unmarked: 0 }]) / mb).toBe(100 + 110);
    expect(spaceWritten([{ bytes: 100 * mb, logged: true, unmarked: 80 * mb }, { bytes: 10 * mb, logged: true, unmarked: 0 }]) / mb, "the old pages go to the log too").toBe(100 + 190);
    expect(spaceTried([{ bytes: 100 * mb, logged: true, unmarked: 0 }, { bytes: 10 * mb, logged: true, unmarked: 0 }]) / mb).toBeCloseTo(210 * 1.05 + 64, 3);
    expect(spaceNeeded([{ bytes: 100 * mb, logged: true, unmarked: 0 }, { bytes: 10 * mb, logged: true, unmarked: 0 }]) / mb).toBeCloseTo(210 * 1.05 + 256, 3);
    expect(spaceNeeded([{ bytes: 700 * mb, logged: false, unmarked: 700 * mb }, { bytes: 10 * mb, logged: true, unmarked: 0 }]) / mb).toBeCloseTo(1400 * 1.05 + 256, 3);
    // The same server under two names is still one disk, for which both databases count.
    const keyring = new URL(db.cfg.keyringDatabaseUrl);
    expect(keyring.hostname).toBe("localhost");
    keyring.hostname = "127.0.0.1";
    const lines = (await maintain({ ...db.cfg, keyringDatabaseUrl: keyring.toString() })).text.split("\n").filter((l) => l.startsWith("the largest table"));
    expect(lines).toEqual([expect.stringMatching(/^the largest table is \S+ with \d+ MB\. This needs about \d+ MB of free space on the disk of the database$/)]);
  });

  it("counts the pages that PostgreSQL may log when it reads them: those no VACUUM has seen since they were written", async () => {
    const unmarked = async (): Promise<number> => (await relationSizes(ring, ["public.fresh_rows"]))[0]!.unmarked;
    await ring.query("create table fresh_rows with (autovacuum_enabled = off) as select g from generate_series(1, 10000) g");
    try {
      expect(await unmarked()).toBe(Number((await ring.query<{ b: string }>("select pg_relation_size('fresh_rows') as b")).rows[0]!.b));
      await ring.query("vacuum fresh_rows");
      expect(await unmarked()).toBe(0);
    } finally {
      await ring.query("drop table fresh_rows");
    }
  });

  it("names only a session of the same database that holds the statistics, and one without a name by its pid", async () => {
    const pids: number[] = [];
    for (const url of [db.cfg.keyringDatabaseUrl, db.cfg.databaseUrl]) {
      const c = await session(url, "select 1 from pg_statistic");
      await c.query("set application_name = ''");
      pids.push((await c.query<{ p: number }>("select pg_backend_pid() as p")).rows[0]!.p);
    }
    const r = await maintain(db.cfg);
    expect(r.code).toBe(1);
    expect(r.text).toContain(`not clean: keyring: pg_catalog.pg_statistic: it stays in use by the session with pid ${String(pids[0])}. End`);
    expect(r.text).toContain(`not clean: item store: pg_catalog.pg_statistic: it stays in use by the session with pid ${String(pids[1])}. End`);
  });

  it("the command itself ends with 1 when it is refused, names a wrong setting, and with 64 for an argument", async () => {
    const run = (env: Record<string, string>, ...args: string[]): Promise<{ code: number | null; text: string }> =>
      new Promise((resolve) => {
        const cwd = new URL("../..", import.meta.url).pathname;
        const child = spawn(process.execPath, ["--import", "tsx", "src/cli/maintain.ts", ...args], { cwd, env: { PATH: process.env["PATH"] ?? "", ...env }, stdio: ["ignore", "pipe", "pipe"] });
        let text = "";
        child.stdout.on("data", (d: Buffer) => (text += d.toString()));
        child.stderr.on("data", (d: Buffer) => (text += d.toString()));
        child.on("close", (code) => resolve({ code, text }));
      });
    const env = {
      WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
      DATABASE_URL: db.cfg.databaseUrl,
      WITAN_KEYRING_DATABASE_URL: db.cfg.keyringDatabaseUrl,
      WITAN_APP_DB_PASSWORD: APP_TEST_PASSWORD,
      WITAN_INDEXER_DB_PASSWORD: INDEXER_TEST_PASSWORD,
    };
    const lock = await takeBackupLock(db.cfg.databaseUrl, "witan-backup");
    expect(await run(env)).toEqual({ code: 1, text: "maintain failed: another backup or `witan maintain` is running\n" });
    await lock.end();
    const wrong = await run({ ...env, WITAN_APP_DB_PASSWORD: "short" });
    expect(wrong.code).toBe(1);
    expect(wrong.text).toMatch(/^maintain failed: the configuration is not valid: .*WITAN_APP_DB_PASSWORD/);
    expect(await run({}, "--now")).toEqual({ code: 64, text: "usage: witan maintain\n" });
  });

  it("takes no arguments", async () => {
    const err: string[] = [];
    expect(await runMaintainCli(["--now"], { cfg: () => db.cfg, clock: systemClock, out: () => undefined, err: (m) => err.push(m) })).toBe(64);
    expect(err).toEqual(["usage: witan maintain"]);
  });
});

describe("a database owner who is no superuser", () => {
  it("is refused before anything is written without the right to a checkpoint; with it the run ends with 0, and what it cannot do is a note", async () => {
    const db = await startTestDb();
    const ring = new pg.Pool({ connectionString: db.cfg.keyringDatabaseUrl, max: 1 });
    surviveLostConnections(ring);
    try {
      await db.pool.query("create role plain_owner login bypassrls password 'plain-owner-pw'");
      for (const d of [db.pool, ring]) {
        await d.query("do $$ begin execute format('alter database %I owner to plain_owner', current_database()); end $$");
        await d.query(
          `do $$ declare t text; begin
             for t in select nspname from pg_namespace where nspname in ('public', 'search', 'readlog') loop execute format('alter schema %I owner to plain_owner', t); end loop;
             for t in select format('%I.%I', schemaname, tablename) from pg_tables where schemaname in ('public', 'search', 'readlog') loop execute format('alter table %s owner to plain_owner', t); end loop;
           end $$`,
        );
      }
      const as = (url: string): string => {
        const u = new URL(url);
        u.username = "plain_owner";
        u.password = "plain-owner-pw";
        return u.toString();
      };
      const cfg = { ...db.cfg, databaseUrl: as(db.cfg.databaseUrl), keyringDatabaseUrl: as(db.cfg.keyringDatabaseUrl) };
      const node = async (): Promise<unknown> => (await ring.query("select pg_relation_filenode('org_keys') as n")).rows[0];
      const before = await node();
      await expect(maintain(cfg)).rejects.toThrow("the owner role of the keyring database lacks the privileges of the role pg_checkpoint");
      expect(await node()).toEqual(before);
      // PostgreSQL answers in English in the image, so the count is readable without the right to set the language.
      await db.pool.query("grant pg_checkpoint to plain_owner");
      const r = await maintain(cfg);
      expect(r.text).toContain("may not switch the write-ahead log");
      expect(r.text).toContain("note: the owner role of the keyring database may not list the database folder");
      expect(r.code).toBe(0);
      for (const d of [db.pool, ring]) await d.query("grant execute on function pg_ls_dir(text, boolean, boolean), pg_stat_file(text, boolean) to plain_owner");
      expect((await maintain(cfg)).text).not.toContain("may not list");
      await db.pool.query("drop table storage_maintenance");
      await expect(maintain(cfg)).rejects.toThrow("this database has not been upgraded to this release");
    } finally {
      await ring.end();
      await db.stop();
    }
  });
});

describe("a disk with too little space", () => {
  it("is noticed before the first table is written, and the run ends; with the space it ends with 0", async () => {
    const db = await startTestDb({}, { diskMb: 600 });
    const ring = new pg.Pool({ connectionString: db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(ring);
    const disk = "/var/lib/postgresql";
    try {
      await ring.query(
        `insert into item_data_keys (dek_id, wrap_kind, wrapped, key_ref, aad_layout, writer_handle, scope_id, status_class, target_scope_id)
         select 'dk_' || g, 'person', decode(repeat(md5(g::text), 4), 'hex'), 1, 1, 'w', 's', 'private', '' from generate_series(1, 200000) g`,
      );
      await ring.query("checkpoint");
      const size = Number((await ring.query<{ b: string }>("select pg_total_relation_size('item_data_keys') as b")).rows[0]!.b);
      // Room for one copy of the table and not for its log.
      await db.container.exec(["sh", "-c", `fallocate -l $(( $(df -k ${disk} | tail -1 | awk '{print $4}') - ${String(Math.ceil((size * 1.5) / 1024))} ))K ${disk}/filler`]);
      const nodes = async (): Promise<unknown> => (await ring.query("select relname, pg_relation_filenode(oid) as n from pg_class where relkind = 'r' and relnamespace = 'public'::regnamespace order by 1")).rows;
      const before = await nodes();
      await expect(maintain(db.cfg)).rejects.toThrow(/^the disk of the database has less than \d+ MB free, so no table was written\. Free about \d+ MB there, then run this again$/);
      expect(await nodes()).toEqual(before);
      expect((await db.container.exec(["sh", "-c", `find ${disk} -path '*pgsql_tmp/*'`])).output, "nothing is left of the check").toBe("");
      await db.container.exec(["rm", `${disk}/filler`]);
      expect((await maintain(db.cfg)).code).toBe(0);
    } finally {
      await ring.end();
      await db.stop();
    }
  });
});

describe("a keyring on a PostgreSQL server of its own", () => {
  it("needs room there for its own tables only, not for a large search index on the other server", async () => {
    const own = await startPostgres(undefined, { diskMb: 300 });
    const ringUrl = new URL(own.getConnectionUri());
    ringUrl.pathname = "/witan_keyring";
    const db = await startTestDb();
    const cfg = { ...db.cfg, keyringDatabaseUrl: ringUrl.toString() };
    try {
      // About 130 MB, so twice its size is more than the whole disk of the keyring.
      await db.pool.query("insert into search.entries (version_id, tsv, embedding) select 'v' || g, '', array_fill(1, array[2000])::vector from generate_series(1, 16000) g");
      await runKeyringMigrations(cfg);
      const r = await maintain(cfg);
      expect(r.text).toMatch(/^the largest table is \S+ with \d MB\. This needs about 2\d\d MB of free space on the disk of the keyring database\nthe largest table is search\.entries with 1\d\d MB\. This needs about [56]\d\d MB of free space on the disk of the item store database\n/);
      expect(r.code).toBe(0);
    } finally {
      await db.stop();
      await own.stop();
    }
  });
});

describe("a database that was killed while it wrote a table again", () => {
  it("fails the run and names the files that no table owns, until they are removed", async () => {
    const hostPort = await new Promise<number>((resolve) => {
      const s = createServer();
      s.listen(0, () => {
        const { port } = s.address() as AddressInfo;
        s.close(() => resolve(port));
      });
    });
    const db = await startTestDb({}, { hostPort });
    const ring = new pg.Pool({ connectionString: db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(ring);
    for (const p of [db.pool, db.app, db.indexer, ring]) p.on("error", () => undefined);
    try {
      await ring.query(
        `insert into item_data_keys (dek_id, wrap_kind, wrapped, key_ref, aad_layout, writer_handle, scope_id, status_class, target_scope_id)
         select 'dk_' || g, 'person', convert_to('CRASHKEY' || g, 'UTF8'), 1, 1, 'w', 's', 'private', '' from generate_series(1, 2000) g`,
      );
      expect((await maintain(db.cfg)).code).toBe(0);
      // The rewrite of a table, stopped before its end: `cluster` makes the same copy as `vacuum full` and may run in a transaction that stays open.
      const c = new pg.Client({ connectionString: db.cfg.keyringDatabaseUrl });
      c.on("error", () => undefined);
      await c.connect();
      const index = (await ring.query<{ i: string }>("select indexrelid::regclass::text as i from pg_index where indrelid = 'item_data_keys'::regclass and indisprimary")).rows[0]!.i;
      await c.query(`begin; cluster item_data_keys using ${index}`);
      // So that the copy is on the disk and not only in memory, as after a rewrite of a large table.
      await ring.query("checkpoint");
      // Stopped first: otherwise the session can notice the end of the main process and still clean up before it is killed itself.
      const pid = (await c.query<{ p: number }>("select pg_backend_pid() as p")).rows[0]!.p;
      await db.container.exec(["sh", "-c", `kill -STOP ${String(pid)}`]);
      const id = db.container.getId();
      execFileSync("docker", ["kill", id]);
      execFileSync("docker", ["start", id]);
      await expect.poll(() => Promise.all([ring.query("select 1"), db.pool.query("select 1")]).then(() => true, () => false), { timeout: 60_000, interval: 300 }).toBe(true);

      await ring.query("delete from item_data_keys where dek_id = 'dk_77'");
      const r = await maintain(db.cfg);
      expect(r.code).toBe(1);
      const m = /not clean: keyring: no table owns the files? ([\d, ]+) in (base\/\d+)\./.exec(r.text);
      expect(m, r.text).not.toBeNull();
      const files = m![1]!.split(", ");
      const held = await db.container.exec(["sh", "-c", `cd "$PGDATA/${m![2]!}" && grep -la CRASHKEY77 ${files.join(" ")}`]);
      expect(held.output.trim(), "the deleted key is in one of them").not.toBe("");
      expect((await ring.query("select count(*)::int as n from item_data_keys")).rows[0].n).toBe(1999);

      await db.container.exec(["sh", "-c", `cd "$PGDATA/${m![2]!}" && for f in ${files.join(" ")}; do rm -f "$f" "$f".* "$f"_*; done; touch 4000000001`]);
      const after = await maintain(db.cfg);
      expect(after.text, "an empty file holds nothing").not.toContain("no table owns");
      expect(after.code).toBe(0);
    } finally {
      await ring.end();
      await db.stop();
    }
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
      surviveLostConnections(items);
      await items.query("create database witan_keyring");
      const ring = new pg.Pool({ connectionString: cfg.keyringDatabaseUrl, max: 2 });
      surviveLostConnections(ring);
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
