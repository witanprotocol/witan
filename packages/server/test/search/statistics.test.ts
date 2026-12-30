// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync } from "node:fs";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import { runner } from "node-pg-migrate";
import pg from "pg";
import { afterEach, describe, expect, it } from "vitest";
import { loadConfig, type Config } from "../../src/config.js";
import { finishStorageRewrite, runItemMigrations } from "../../src/db/migrate.js";
import { rewriteHolders, type RewriteNotice } from "../../src/upgrade/physical.js";
import { UpgradeRefusal } from "../../src/upgrade/plan.js";
import { PGVECTOR_IMAGE, PGVECTOR_PG17_IMAGE, startPostgres } from "../helpers/db.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

// BP-41 (REQ-CRYPT-012, ruling #264): `search.entries` is UNLOGGED, but its planner statistics go to `pg_statistic`, a logged catalog, and so to WAL and every
// physical backup: the most common lexemes of `tsv` (item words) and histogram bounds of `embedding` (whole vectors). Migration 0061 turns them off, removes the
// live rows and leaves a pending marker; the server then rewrites the catalog and does not serve until it has proved the old rows left the files. The word below
// is in every row, so any ANALYZE of the columns would sample it. The rows hold three words only, so the statistics row of `tsv` stays small enough to be stored
// uncompressed and the file check below can see the word. The vectors have 3 dimensions: the 384 of the default model are too wide for PostgreSQL to sample.
const WORD = "zymurgical";
const ITEM_DIR = new URL("../../migrations", import.meta.url).pathname;
const upTo = (last: string): number => readdirSync(ITEM_DIR).filter((f) => /^\d{4}_/.test(f) && f.slice(0, 4) <= last).length;
/** Short waits for what holds the removed rows; the release waits 60 s. */
const QUICK = { rewriteWaitMs: 1_500, rewritePollMs: 250 };
const IMAGES = [
  ["PostgreSQL 18", PGVECTOR_IMAGE],
  ["PostgreSQL 17", PGVECTOR_PG17_IMAGE],
] as const;

type Db = Pick<pg.Pool, "query">;

async function seed(db: Db, analyze: boolean): Promise<void> {
  // The owner role of the tests is the container's superuser, so row-level security does not apply to these rows.
  await db.query(
    `insert into search.entries (version_id, tsv, embedding)
     select 'v-' || g, to_tsvector('simple', 'the ${WORD} notes'), ('[' || g / 300.0 || ',' || (g * 7 % 300) / 300.0 || ',0.5]')::vector
       from generate_series(1, 300) g`,
  );
  if (analyze) await db.query("analyze search.entries");
}

/** What the statistics catalog holds for the two content columns. */
async function contentStats(db: Db): Promise<{ attname: string; mcv: boolean; mce: boolean; hist: boolean }[]> {
  const { rows } = await db.query<{ attname: string; mcv: boolean; mce: boolean; hist: boolean }>(
    `select attname::text, most_common_vals is not null as mcv, most_common_elems is not null as mce, histogram_bounds is not null as hist
       from pg_stats where schemaname = 'search' and tablename = 'entries' and attname in ('tsv', 'embedding') order by attname`,
  );
  return rows;
}
const ANALYZED = [
  { attname: "embedding", mcv: false, mce: false, hist: true },
  { attname: "tsv", mcv: false, mce: true, hist: false },
];

/** Whether the file of `pg_statistic` holds the word, after a checkpoint has written every page. */
async function statisticFileHolds(db: Db, word: string): Promise<boolean> {
  await db.query("checkpoint");
  const b = (await db.query<{ b: Buffer }>("select pg_read_binary_file(pg_relation_filepath('pg_catalog.pg_statistic')) as b")).rows[0]!.b;
  return b.includes(Buffer.from(word));
}

const fileNode = async (db: Db): Promise<string> => (await db.query<{ f: string }>("select pg_relation_filenode('pg_catalog.pg_statistic')::text as f")).rows[0]!.f;
const pending = async (db: Db): Promise<number> => (await db.query("select 1 from storage_rewrite_pending")).rowCount ?? 0;
const targets = async (db: Db): Promise<string> =>
  (await db.query<{ n: string }>("select string_agg(attname || '=' || coalesce(attstattarget, -1), ',' order by attname) as n from pg_attribute where attrelid = 'search.entries'::regclass and attname in ('tsv', 'embedding')")).rows[0]!.n;
const recorded = async (db: Db): Promise<boolean> => ((await db.query("select 1 from pgmigrations where name like '0061%'")).rowCount ?? 0) === 1;

const configFor = (c: StartedPostgreSqlContainer): Config => {
  const keyring = new URL(c.getConnectionUri());
  keyring.pathname = "/witan_keyring";
  return loadConfig({ WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: c.getConnectionUri(), WITAN_KEYRING_DATABASE_URL: keyring.toString() });
};
const as = (cfg: Config, user: string, password: string): Config => {
  const url = new URL(cfg.databaseUrl);
  url.username = user;
  url.password = password;
  return { ...cfg, databaseUrl: url.toString() };
};

async function refusal(p: Promise<unknown>): Promise<UpgradeRefusal> {
  const err = await p.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(UpgradeRefusal);
  return err as UpgradeRefusal;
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

  /** A store migrated up to 0060 (the release before this fix) as the container's superuser, seeded (analysed or not) when `rows` says so. */
  async function before0061(opts: { image?: string; rows?: "analysed" | "not analysed" } = {}): Promise<{ cfg: Config; owner: pg.Client }> {
    container = await startPostgres(undefined, opts.image ? { image: opts.image } : {});
    const cfg = configFor(container);
    await runner({ databaseUrl: cfg.databaseUrl, dir: ITEM_DIR, direction: "up", migrationsTable: "pgmigrations", count: upTo("0060"), log: () => undefined });
    const owner = new pg.Client({ connectionString: cfg.databaseUrl });
    clients.push(owner);
    await owner.connect();
    if (opts.rows) await seed(owner, opts.rows === "analysed");
    if (opts.rows === "analysed") {
      // The control: before the fix the statistics hold the item words and whole vectors, in the file of a logged catalog.
      expect(await contentStats(owner)).toEqual(ANALYZED);
      expect(await statisticFileHolds(owner, WORD)).toBe(true);
    }
    return { cfg, owner };
  }

  /**
   * An owner role as a managed PostgreSQL gives one: BYPASSRLS (what refuseOrdinaryOwner accepts), not a superuser, owning the projection and its schema,
   * and owning every table and function of the public schema (not an extension's), as the role that ran the earlier migrations does: the migrations
   * after 0061 alter or reference some of them (0062 alters webauthn_challenges, 0063 references page_sessions, 0064 adds triggers to users, 0069 replaces
   * scopes_app_insert_guard, 0082 alters readlog.entries, so it owns that schema and its tables too). `dbOwner` makes it the database's owner; `checkpoint` grants pg_checkpoint, with or without INHERIT.
   */
  async function managedOwner(owner: pg.Client, cfg: Config, rights: { dbOwner: boolean; checkpoint: "none" | "inherit" | "no inherit" }): Promise<Config> {
    await owner.query("create role bp41_owner login bypassrls password 'bp41-owner-pw'");
    await owner.query("alter schema search owner to bp41_owner");
    await owner.query("alter table search.entries owner to bp41_owner");
    await owner.query("grant usage, create on schema public to bp41_owner");
    await owner.query("do $$ declare t text; begin for t in select tablename from pg_tables where schemaname = 'public' loop execute format('alter table public.%I owner to bp41_owner', t); end loop; end $$");
    await owner.query("alter schema readlog owner to bp41_owner");
    await owner.query("do $$ declare t text; begin for t in select tablename from pg_tables where schemaname = 'readlog' loop execute format('alter table readlog.%I owner to bp41_owner', t); end loop; end $$");
    await owner.query(
      "do $$ declare f regprocedure; begin for f in select p.oid::regprocedure from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'public' and not exists (select 1 from pg_depend d where d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e') loop execute format('alter function %s owner to bp41_owner', f); end loop; end $$",
    );
    if (rights.dbOwner) await owner.query("select format('alter database %I owner to bp41_owner', current_database()) as q").then((r) => owner.query(r.rows[0].q as string));
    if (rights.checkpoint !== "none") await owner.query(`grant pg_checkpoint to bp41_owner with inherit ${rights.checkpoint === "inherit" ? "true" : "false"}`);
    return as(cfg, "bp41_owner", "bp41-owner-pw");
  }

  it.each(IMAGES)(
    "a new store (%s): no rewrite is pending; after ANALYZE and VACUUM ANALYZE no statistics of tsv or embedding exist and the catalog file holds no item word; every projection column that may hold content has statistics off",
    async (_name, image) => {
      t = await startTestDb({}, { image });
      expect(await pending(t.pool)).toBe(0);
      await seed(t.pool, true);
      await t.pool.query("vacuum (analyze) search.entries");
      expect(await contentStats(t.pool)).toEqual([]);
      expect(await statisticFileHolds(t.pool, WORD)).toBe(false);
      // Schema guard (Sol S3, S4): a later migration that adds a column, an expression index or extended statistics to the projection must decide here.
      const sampled = (
        await t.pool.query<{ c: string }>(
          `select c.relname || '.' || a.attname as c from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace
            where n.nspname = 'search' and c.relkind in ('r', 'p', 'm') and a.attnum > 0 and not a.attisdropped and coalesce(a.attstattarget, -1) <> 0 order by 1`,
        )
      ).rows.map((r) => r.c);
      expect(sampled, "columns of the projection that ANALYZE samples: only these, which hold no item content").toEqual(
        ["entries.version_id", "state.built_at", "state.dimension", "state.model_id", "state.row_count", "state.singleton"],
      );
      const expressions = await t.pool.query("select 1 from pg_index i join pg_class c on c.oid = i.indrelid join pg_namespace n on n.oid = c.relnamespace where n.nspname = 'search' and i.indexprs is not null");
      expect(expressions.rowCount, "no expression index on the projection (ANALYZE samples its expressions)").toBe(0);
      const extended = await t.pool.query("select 1 from pg_statistic_ext s join pg_class c on c.oid = s.stxrelid join pg_namespace n on n.oid = c.relnamespace where n.nspname = 'search'");
      expect(extended.rowCount, "no extended statistics on the projection").toBe(0);
    },
  );

  it.each(IMAGES)(
    "an upgraded store (%s): the statistics an earlier ANALYZE wrote are removed, the catalog is rewritten without them and the marker removed; a later ANALYZE writes none",
    async (_name, image) => {
      const { cfg, owner } = await before0061({ image, rows: "analysed" });
      const fileBefore = await fileNode(owner);
      await runItemMigrations(cfg);
      expect(await contentStats(owner)).toEqual([]);
      expect(await pending(owner)).toBe(0);
      expect(await fileNode(owner)).not.toBe(fileBefore);
      expect(await statisticFileHolds(owner, WORD)).toBe(false);
      await owner.query("vacuum (analyze) search.entries");
      expect(await contentStats(owner)).toEqual([]);
    },
  );

  it("a new install from an empty database, owner role without pg_checkpoint (a new managed install): starts, no rewrite pending, targets 0, catalog not rewritten (Remy 3, Cass round 3 test 1)", async () => {
    container = await startPostgres();
    const cfg = configFor(container);
    const su = new pg.Client({ connectionString: cfg.databaseUrl });
    clients.push(su);
    await su.connect();
    // The extensions and roles of the first migrations need a superuser, which a managed service's administrator role stands in for; the search projection
    // (0013) and everything after it, 0061 included, run in the server's first start as the managed owner role.
    await su.query("create role bp41_owner login superuser bypassrls password 'bp41-owner-pw'");
    await su.query("select format('alter database %I owner to bp41_owner', current_database()) as q").then((r) => su.query(r.rows[0].q as string));
    const limited = as(cfg, "bp41_owner", "bp41-owner-pw");
    await runner({ databaseUrl: limited.databaseUrl, dir: ITEM_DIR, direction: "up", migrationsTable: "pgmigrations", count: upTo("0012"), log: () => undefined });
    await su.query("alter role bp41_owner nosuperuser");
    expect(await su.query("select to_regclass('search.entries') as r").then((r) => r.rows[0].r)).toBeNull();
    const fileBefore = await fileNode(su);
    await runItemMigrations(limited, QUICK);
    expect(await recorded(su)).toBe(true);
    expect(await pending(su)).toBe(0);
    expect(await targets(su)).toBe("embedding=0,tsv=0");
    expect(await fileNode(su)).toBe(fileBefore);
  });

  it("an empty legacy projection whose aborted ANALYZE left item words in the catalog file (Sol T1): the rewrite is pending, refused without pg_checkpoint; a start that may rewrite removes the word", async () => {
    const { cfg, owner } = await before0061({ rows: "not analysed" });
    // A crash during the first ANALYZE: its statistics rows are aborted, so pg_stats shows none, but their bytes are in the catalog's file, and crash recovery
    // empties the unlogged projection. ANALYZE may run in a transaction block, so a rollback leaves the same state.
    await owner.query("begin");
    await owner.query("analyze search.entries");
    await owner.query("rollback");
    await owner.query("truncate search.entries");
    expect(await contentStats(owner)).toEqual([]);
    expect(await statisticFileHolds(owner, WORD), "control: the aborted rows are in the file").toBe(true);
    const limited = await managedOwner(owner, cfg, { dbOwner: true, checkpoint: "none" });
    expect((await refusal(runItemMigrations(limited, QUICK))).check).toBe("rewrite_rights");
    expect(await pending(owner)).toBe(1);
    await runItemMigrations(cfg, QUICK);
    expect(await pending(owner)).toBe(0);
    expect(await statisticFileHolds(owner, WORD)).toBe(false);
  });

  it.each([
    ["rows never analysed, no pg_checkpoint (Sol S1)", "not analysed", "none"],
    ["rows analysed, pg_checkpoint granted WITH INHERIT FALSE (Rex X3)", "analysed", "no inherit"],
  ] as const)("an owner role that may not rewrite the catalog, %s: refused before any rewrite, with the statistics off and the rewrite pending; once granted, the next start finishes it", async (_name, rows, checkpoint) => {
    const { cfg, owner } = await before0061({ rows });
    const limited = await managedOwner(owner, cfg, { dbOwner: true, checkpoint });
    const fileBefore = await fileNode(owner);
    const err = await refusal(runItemMigrations(limited, QUICK));
    expect(err.check).toBe("rewrite_rights");
    expect(err.message).toMatch(/pg_checkpoint/);
    expect(await recorded(owner)).toBe(true);
    expect(await pending(owner)).toBe(1);
    expect(await targets(owner)).toBe("embedding=0,tsv=0");
    expect(await contentStats(owner)).toEqual([]);
    expect(await fileNode(owner)).toBe(fileBefore);
    await owner.query("grant pg_checkpoint to bp41_owner with inherit true");
    await runItemMigrations(limited, QUICK);
    expect(await pending(owner)).toBe(0);
    expect(await fileNode(owner)).not.toBe(fileBefore);
    expect(await statisticFileHolds(owner, WORD)).toBe(false);
  });

  it("a stop after the migration and before the rewrite (Rex X1): the next start, with a role that may not rewrite, refuses; once granted, it finishes and the word is gone", async () => {
    const { cfg, owner } = await before0061({ rows: "analysed" });
    // The migrations alone, as a start that stopped right after them does.
    await runner({ databaseUrl: cfg.databaseUrl, dir: ITEM_DIR, direction: "up", migrationsTable: "pgmigrations", log: () => undefined });
    expect(await contentStats(owner)).toEqual([]);
    expect(await pending(owner)).toBe(1);
    expect(await statisticFileHolds(owner, WORD), "control: the cleared rows are still in the file").toBe(true);
    const limited = await managedOwner(owner, cfg, { dbOwner: true, checkpoint: "none" });
    await owner.query("grant select, delete on storage_rewrite_pending to bp41_owner");
    expect((await refusal(runItemMigrations(limited, QUICK))).check).toBe("rewrite_rights");
    expect(await pending(owner)).toBe(1);
    await owner.query("grant pg_checkpoint to bp41_owner");
    await runItemMigrations(limited, QUICK);
    expect(await pending(owner)).toBe(0);
    expect(await statisticFileHolds(owner, WORD)).toBe(false);
  });

  it("a transaction that can still see the cleared rows (Rex X2): refused naming it, the word still in the file; once it ends, the rewrite removes the word and switches the WAL before its checkpoint (Sol S2)", async () => {
    const { cfg, owner } = await before0061({ rows: "analysed" });
    const holder = new pg.Client({ connectionString: cfg.databaseUrl, application_name: "bp41-holder" });
    clients.push(holder);
    await holder.connect();
    await holder.query("begin isolation level repeatable read");
    await holder.query("select 1");
    await runner({ databaseUrl: cfg.databaseUrl, dir: ITEM_DIR, direction: "up", migrationsTable: "pgmigrations", log: () => undefined });
    const fileBefore = await fileNode(owner);
    const err = await refusal(finishStorageRewrite(cfg, QUICK));
    expect(err.check).toBe("rewrite_held");
    expect(err.message).toContain("bp41-holder");
    expect(await pending(owner)).toBe(1);
    expect(await fileNode(owner)).toBe(fileBefore);
    expect(await statisticFileHolds(owner, WORD), "control: the cleared rows are still in the file").toBe(true);
    await holder.query("commit");
    const segment = (await owner.query<{ s: string }>("select pg_walfile_name(pg_current_wal_lsn()) as s")).rows[0]!.s;
    await finishStorageRewrite(cfg, QUICK);
    expect(await pending(owner)).toBe(0);
    expect(await statisticFileHolds(owner, WORD)).toBe(false);
    // Names only: a recycled WAL file can hold stale bytes past its write position, so its content is no test (Cass P8).
    const redo = (await owner.query<{ s: string }>("select pg_walfile_name(redo_lsn) as s from pg_control_checkpoint()")).rows[0]!.s;
    expect(redo > segment, `the checkpoint's redo segment ${redo} follows the segment ${segment} that was current before the rewrite`).toBe(true);
  });

  it("a transaction that read the statistics and stays open (Sol T2): refused once the lock wait times out, naming pg_statistic and the session, the rewrite pending; once it ends, the next start finishes", async () => {
    const { cfg, owner } = await before0061({ rows: "analysed" });
    await runner({ databaseUrl: cfg.databaseUrl, dir: ITEM_DIR, direction: "up", migrationsTable: "pgmigrations", log: () => undefined });
    // READ COMMITTED: the snapshot is released after the statement, so nothing holds the horizon, but the lock on pg_statistic stays until the transaction ends.
    const reader = new pg.Client({ connectionString: cfg.databaseUrl, application_name: "bp41-reader" });
    clients.push(reader);
    await reader.connect();
    await reader.query("begin");
    await reader.query("select count(*) from pg_stats");
    const err = await refusal(finishStorageRewrite(cfg, { ...QUICK, rewriteLockTimeoutMs: 500 }));
    expect(err.check).toBe("rewrite_locked");
    expect(err.message).toContain("pg_statistic");
    expect(err.message).toContain("bp41-reader");
    expect(await pending(owner)).toBe(1);
    await reader.query("commit");
    await finishStorageRewrite(cfg, QUICK);
    expect(await pending(owner)).toBe(0);
    expect(await statisticFileHolds(owner, WORD)).toBe(false);
  });

  it.each([
    ["translated", (n: RewriteNotice): RewriteNotice => ({ ...n, detail: n.detail?.replace(/^(\d+) dead row versions cannot be removed yet\./, "$1 tote Zeilenversionen können noch nicht entfernt werden.") })],
    ["absent", (n: RewriteNotice): RewriteNotice => ({ ...n, detail: undefined })],
  ] as const)("a rewrite whose kept-row count is %s (Rex 1 b): refused as unverified, the rewrite pending", async (_name, notice) => {
    const { cfg, owner } = await before0061({ rows: "analysed" });
    const err = await refusal(runItemMigrations(cfg, { ...QUICK, rewriteNotice: notice }));
    expect(err.check).toBe("rewrite_unverified");
    expect(err.message).toMatch(/GRANT SET ON PARAMETER lc_messages/);
    expect(await pending(owner)).toBe(1);
  });

  it.each([
    ["granted SET on lc_messages: it switches its messages to C", true, "C"],
    ["without that grant: it keeps the role's setting", false, "en_US.utf8"],
  ] as const)("an owner role whose messages default to another setting, %s, and the rewrite completes (Rex 1 b)", async (_name, grant, expected) => {
    const { cfg, owner } = await before0061({ rows: "analysed" });
    const limited = await managedOwner(owner, cfg, { dbOwner: true, checkpoint: "inherit" });
    await owner.query("alter role bp41_owner set lc_messages = 'en_US.utf8'");
    if (grant) await owner.query("grant set on parameter lc_messages to bp41_owner");
    const seen: string[] = [];
    const rewriteSession = async (c: Pick<pg.PoolClient, "query">): Promise<void> => void seen.push((await c.query<{ lc_messages: string }>("show lc_messages")).rows[0]!.lc_messages);
    await runItemMigrations(limited, { ...QUICK, rewriteSession });
    expect(seen).toEqual([expected]);
    expect(await pending(owner)).toBe(0);
    expect(await statisticFileHolds(owner, WORD)).toBe(false);
  });

  it("the holder query counts sessions without a database, so a standby's walsender counts although a role without pg_read_all_stats cannot see its type (Rex 1 a)", async () => {
    let sql = "";
    const db = { query: async (q: string) => ((sql = q), { rows: [] }) } as unknown as Pick<pg.Pool, "query">;
    await rewriteHolders(db, "1");
    expect(sql).toMatch(/s\.datname is null/);
    expect(sql).not.toMatch(/backend_type/);
  });
});
