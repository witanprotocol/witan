// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync } from "node:fs";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import { runner } from "node-pg-migrate";
import pg from "pg";
import { afterEach, describe, expect, it } from "vitest";
import { loadConfig, type Config } from "../../src/config.js";
import { runItemMigrations } from "../../src/db/migrate.js";
import { startPostgres } from "../helpers/db.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

// BP-41 (REQ-CRYPT-012): `search.entries` is UNLOGGED, but its planner statistics go to `pg_statistic`, a logged catalog, and so to WAL and every physical
// backup: the most common lexemes of `tsv` (item words) and histogram bounds of `embedding` (whole vectors). Migration 0061 turns them off and removes what
// an earlier ANALYZE left. The word below is in every row, so any ANALYZE of the columns would sample it. The rows hold three words only, so the statistics row of
// `tsv` stays small enough to be stored uncompressed and the file check below can see the word.
const WORD = "zymurgical";
const ITEM_DIR = new URL("../../migrations", import.meta.url).pathname;
const upTo = (last: string): number => readdirSync(ITEM_DIR).filter((f) => /^\d{4}_/.test(f) && f.slice(0, 4) <= last).length;

type Db = Pick<pg.Pool, "query">;

async function seedAndAnalyze(db: Db): Promise<void> {
  // The owner role of the tests is the container's superuser, so row-level security does not apply to these rows.
  await db.query(
    `insert into search.entries (version_id, tsv, embedding)
     select 'v-' || g, to_tsvector('simple', 'the ${WORD} notes'), ('[' || g / 300.0 || ',' || (g * 7 % 300) / 300.0 || ',0.5]')::vector
       from generate_series(1, 300) g`,
  );
  await db.query("analyze search.entries");
}

/** What the statistics catalog holds for the two content columns. */
async function contentStats(db: Db): Promise<{ attname: string; mcv: boolean; mce: boolean; hist: boolean }[]> {
  const { rows } = await db.query<{ attname: string; mcv: boolean; mce: boolean; hist: boolean }>(
    `select attname::text, most_common_vals is not null as mcv, most_common_elems is not null as mce, histogram_bounds is not null as hist
       from pg_stats where schemaname = 'search' and tablename = 'entries' and attname in ('tsv', 'embedding') order by attname`,
  );
  return rows;
}

/** Whether the file of `pg_statistic` holds the word, after a checkpoint has written every page. */
async function statisticFileHolds(db: Db, word: string): Promise<boolean> {
  await db.query("checkpoint");
  const b = (await db.query<{ b: Buffer }>("select pg_read_binary_file(pg_relation_filepath('pg_catalog.pg_statistic')) as b")).rows[0]!.b;
  return b.includes(Buffer.from(word));
}

describe("the search projection writes no planner statistics of item content (BP-41, REQ-CRYPT-012)", () => {
  let t: TestDb | undefined;
  let container: StartedPostgreSqlContainer | undefined;
  const clients: pg.Client[] = [];
  afterEach(async () => {
    for (const c of clients.splice(0)) await c.end().catch(() => undefined);
    await t?.stop();
    await container?.stop().catch(() => undefined);
    t = undefined;
    container = undefined;
  });

  /** A store migrated up to 0060 (the release before this fix), as the container's superuser, with the projection analyzed. */
  async function analyzedBeforeFix(): Promise<{ cfg: Config; owner: pg.Client }> {
    container = await startPostgres();
    const keyring = new URL(container.getConnectionUri());
    keyring.pathname = "/witan_keyring";
    const cfg = loadConfig({ WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: container.getConnectionUri(), WITAN_KEYRING_DATABASE_URL: keyring.toString() });
    await runner({ databaseUrl: cfg.databaseUrl, dir: ITEM_DIR, direction: "up", migrationsTable: "pgmigrations", count: upTo("0060"), log: () => undefined });
    const owner = new pg.Client({ connectionString: cfg.databaseUrl });
    clients.push(owner);
    await owner.connect();
    await seedAndAnalyze(owner);
    // The control: before the fix the statistics hold the item words and whole vectors, in the file of a logged catalog.
    expect(await contentStats(owner)).toEqual([
      { attname: "embedding", mcv: false, mce: false, hist: true },
      { attname: "tsv", mcv: false, mce: true, hist: false },
    ]);
    expect(await statisticFileHolds(owner, WORD)).toBe(true);
    return { cfg, owner };
  }

  it("a new store: after ANALYZE and VACUUM ANALYZE (what autovacuum runs), no statistics of tsv or embedding exist and the catalog file holds no item word", async () => {
    t = await startTestDb();
    await seedAndAnalyze(t.pool);
    await t.pool.query("vacuum (analyze) search.entries");
    expect(await contentStats(t.pool)).toEqual([]);
    expect(await statisticFileHolds(t.pool, WORD)).toBe(false);
  });

  it("an upgraded store: the statistics an earlier ANALYZE wrote are removed and the catalog is rewritten to a new file; a later ANALYZE writes none", async () => {
    const { cfg, owner } = await analyzedBeforeFix();
    const fileBefore = (await owner.query<{ f: string }>("select pg_relation_filenode('pg_catalog.pg_statistic')::text as f")).rows[0]!.f;
    await runItemMigrations(cfg);
    expect(await contentStats(owner)).toEqual([]);
    expect((await owner.query<{ f: string }>("select pg_relation_filenode('pg_catalog.pg_statistic')::text as f")).rows[0]!.f).not.toBe(fileBefore);
    expect(await statisticFileHolds(owner, WORD)).toBe(false);
    await owner.query("vacuum (analyze) search.entries");
    expect(await contentStats(owner)).toEqual([]);
  });

  /**
   * An owner role as a managed PostgreSQL gives one: BYPASSRLS (what refuseOrdinaryOwner accepts), not a superuser, owning the projection and its schema (so it may clear the
   * table's statistics), and, when `rights` is set, the database's owner and a member of pg_checkpoint (so it may rewrite pg_statistic and force a checkpoint).
   */
  async function managedOwner(owner: pg.Client, cfg: Config, rights: boolean): Promise<string> {
    await owner.query("create role bp41_owner login bypassrls password 'bp41-owner-pw'");
    await owner.query("alter schema search owner to bp41_owner");
    await owner.query("alter table search.entries owner to bp41_owner");
    await owner.query("grant usage, create on schema public to bp41_owner");
    await owner.query("grant all on pgmigrations, pgmigrations_id_seq to bp41_owner");
    if (rights) {
      await owner.query("select format('alter database %I owner to bp41_owner', current_database())").then((r) => owner.query(r.rows[0].format as string));
      await owner.query("grant pg_checkpoint to bp41_owner");
    }
    const url = new URL(cfg.databaseUrl);
    url.username = "bp41_owner";
    url.password = "bp41-owner-pw";
    return url.toString();
  }

  it("an upgraded store whose non-superuser owner role owns the database and may checkpoint (a managed PostgreSQL): the statistics are removed and the catalog rewritten", async () => {
    const { cfg, owner } = await analyzedBeforeFix();
    const url = await managedOwner(owner, cfg, true);
    const fileBefore = (await owner.query<{ f: string }>("select pg_relation_filenode('pg_catalog.pg_statistic')::text as f")).rows[0]!.f;
    // The migrations alone: the org ID backfill that runItemMigrations runs next needs grants this test role does not have.
    await runner({ databaseUrl: url, dir: ITEM_DIR, direction: "up", migrationsTable: "pgmigrations", log: () => undefined });
    expect(await contentStats(owner)).toEqual([]);
    expect((await owner.query<{ f: string }>("select pg_relation_filenode('pg_catalog.pg_statistic')::text as f")).rows[0]!.f).not.toBe(fileBefore);
    expect(await statisticFileHolds(owner, WORD)).toBe(false);
  });

  it("an upgraded store whose owner role may not rewrite the statistics catalog: the migration refuses and changes nothing", async () => {
    const { cfg, owner } = await analyzedBeforeFix();
    const url = await managedOwner(owner, cfg, false);
    await expect(runItemMigrations({ ...cfg, databaseUrl: url })).rejects.toThrow(/pg_checkpoint/);
    expect(await contentStats(owner)).toEqual([
      { attname: "embedding", mcv: false, mce: false, hist: true },
      { attname: "tsv", mcv: false, mce: true, hist: false },
    ]);
    const targets = (await owner.query<{ n: string }>("select string_agg(attname || '=' || coalesce(attstattarget, -1), ',' order by attname) as n from pg_attribute where attrelid = 'search.entries'::regclass and attname in ('tsv', 'embedding')")).rows[0]!.n;
    expect(targets).toBe("embedding=-1,tsv=-1");
    expect((await owner.query("select 1 from pgmigrations where name like '0061%'")).rowCount).toBe(0);
  });
});
