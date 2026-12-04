// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { runner } from "node-pg-migrate";
import pg from "pg";
import { backfillOrgId } from "../directory/org.js";
import type { Config } from "../config.js";

const MIGRATIONS_DIR = new URL("../../migrations", import.meta.url).pathname;
const KEYRING_MIGRATIONS_DIR = new URL("../../migrations-keyring", import.meta.url).pathname;

/** The item store: SQL migrations, then the data upgrade that needs the application's own ID generator. */
export async function runItemMigrations(cfg: Config): Promise<void> {
  await runner({
    databaseUrl: cfg.databaseUrl,
    dir: MIGRATIONS_DIR,
    direction: "up",
    migrationsTable: "pgmigrations",
    log: () => undefined,
  });
  const client = new pg.Client({ connectionString: cfg.databaseUrl });
  await client.connect();
  try {
    await backfillOrgId(client);
  } finally {
    await client.end();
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
