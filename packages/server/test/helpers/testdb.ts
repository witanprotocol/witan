// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import type { Pool } from "pg";
import { loadConfig, type Config } from "../../src/config.js";
import { createPool } from "../../src/db/pool.js";
import { runMigrations } from "../../src/db/migrate.js";
import { startPostgres } from "./db.js";

export interface TestDb {
  container: StartedPostgreSqlContainer;
  cfg: Config;
  pool: Pool;
  stop(): Promise<void>;
}

/** A migrated Postgres for one test file. */
export async function startTestDb(extraEnv: Record<string, string> = {}): Promise<TestDb> {
  const container = await startPostgres();
  // The keyring is its own database in the same container; the migration runner creates it.
  const keyring = new URL(container.getConnectionUri());
  keyring.pathname = "/witan_keyring";
  const cfg = loadConfig({
    WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
    DATABASE_URL: container.getConnectionUri(),
    WITAN_KEYRING_DATABASE_URL: keyring.toString(),
    ...extraEnv,
  });
  await runMigrations(cfg);
  const pool = createPool(cfg);
  return {
    container,
    cfg,
    pool,
    async stop() {
      await pool.end().catch(() => undefined);
      await container.stop().catch(() => undefined);
    },
  };
}
