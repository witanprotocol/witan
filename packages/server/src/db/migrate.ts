// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { runner } from "node-pg-migrate";
import pg from "pg";
import { backfillOrgId } from "../directory/org.js";
import { rewriteStorage, STATISTICS_CATALOGS } from "../upgrade/physical.js";
import type { Config } from "../config.js";

const MIGRATIONS_DIR = new URL("../../migrations", import.meta.url).pathname;
const KEYRING_MIGRATIONS_DIR = new URL("../../migrations-keyring", import.meta.url).pathname;

export interface ItemMigrationOptions {
  log?: (msg: string) => void;
  /** Test hooks of the storage rewrite: how long it waits for what holds the removed rows. Absent in the release entry point (60 s). */
  rewriteWaitMs?: number;
  rewritePollMs?: number;
}

/** The item store: SQL migrations, the storage rewrite a migration left pending, then the data upgrade that needs the application's own ID generator. */
export async function runItemMigrations(cfg: Config, opts: ItemMigrationOptions = {}): Promise<void> {
  await runner({
    databaseUrl: cfg.databaseUrl,
    dir: MIGRATIONS_DIR,
    direction: "up",
    migrationsTable: "pgmigrations",
    log: () => undefined,
  });
  await finishStorageRewrite(cfg, opts);
  const client = new pg.Client({ connectionString: cfg.databaseUrl });
  await client.connect();
  try {
    await backfillOrgId(client);
  } finally {
    await client.end();
  }
}

/**
 * The rewrite of the statistics catalogs that migration 0061 leaves pending when the search projection held rows or statistics (BP-41, REQ-CRYPT-012, ruling
 * #264): the migration removed the live statistics rows of item content, and this removes their dead versions from the files. Runs at every start while the
 * marker row is there, so a stop anywhere before its end is finished by the next start (Rex X1). Throws `UpgradeRefusal` (the server does not serve) when it
 * cannot prove the rewrite; the marker then stays.
 */
export async function finishStorageRewrite(cfg: Config, opts: ItemMigrationOptions = {}): Promise<void> {
  const log = opts.log ?? (() => undefined);
  const owner = new pg.Pool({ connectionString: cfg.databaseUrl, max: 2 });
  try {
    const pending = (await owner.query<{ x: string }>("select cleared_xid::text as x from storage_rewrite_pending where what = 'search_statistics'")).rows[0];
    if (!pending) return;
    log("witan: removing old planner statistics of the search index from the database files; the server starts when it is done");
    await rewriteStorage({
      owner,
      relations: STATISTICS_CATALOGS,
      clearedXid: pending.x,
      subject: "the old planner statistics of the search index (words of item content)",
      log,
      ...(opts.rewriteWaitMs !== undefined ? { waitMs: opts.rewriteWaitMs } : {}),
      ...(opts.rewritePollMs !== undefined ? { pollMs: opts.rewritePollMs } : {}),
    });
    // Only after the checkpoint returned: any failure before this leaves the marker, and the next start repeats the rewrite.
    await owner.query("delete from storage_rewrite_pending where what = 'search_statistics'");
    log("witan: the old planner statistics of the search index are removed");
  } finally {
    await owner.end();
  }
}

/**
 * Creates the keyring database if it is absent (Postgres init scripts never run on an existing slice 1 volume), then runs its own
 * migrations with their own table. Needs a role that may create a database; that is the owner role.
 */
export async function runKeyringMigrations(cfg: Config): Promise<void> {
  const target = new URL(cfg.keyringDatabaseUrl);
  const dbName = decodeURIComponent(target.pathname.replace(/^\//, ""));
  if (!/^[A-Za-z0-9_]+$/.test(dbName)) throw new Error("the keyring database name may hold only letters, digits and underscores");
  const maintenance = new URL(cfg.keyringDatabaseUrl);
  maintenance.pathname = "/postgres";
  const admin = new pg.Client({ connectionString: maintenance.toString() });
  await admin.connect();
  try {
    const exists = await admin.query("select 1 from pg_database where datname = $1", [dbName]);
    if (exists.rowCount === 0) {
      try {
        await admin.query(`create database "${dbName}"`);
      } catch (err) {
        if ((err as { code?: string }).code !== "42P04") throw err; // created by a concurrent start: fine
      }
    }
  } finally {
    await admin.end();
  }
  await runner({
    databaseUrl: cfg.keyringDatabaseUrl,
    dir: KEYRING_MIGRATIONS_DIR,
    direction: "up",
    migrationsTable: "pgmigrations_keyring",
    log: () => undefined,
  });
}

/** Both databases. Startup runs the two halves separately, with `readlog.purge()` between them (Task 3). */
export async function runMigrations(cfg: Config): Promise<void> {
  await runItemMigrations(cfg);
  await runKeyringMigrations(cfg);
}
