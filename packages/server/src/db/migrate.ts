// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { runner } from "node-pg-migrate";
import pg from "pg";
import { backfillOrgId } from "../directory/org.js";
import type { Config } from "../config.js";

const MIGRATIONS_DIR = new URL("../../migrations", import.meta.url).pathname;

export async function runMigrations(cfg: Config): Promise<void> {
  await runner({
    databaseUrl: cfg.databaseUrl,
    dir: MIGRATIONS_DIR,
    direction: "up",
    migrationsTable: "pgmigrations",
    log: () => undefined,
  });
  // Data upgrade that needs the application's own ID generator, so it runs right after the SQL migrations.
  const client = new pg.Client({ connectionString: cfg.databaseUrl });
  await client.connect();
  try {
    await backfillOrgId(client);
  } finally {
    await client.end();
  }
}
