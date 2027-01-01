// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import type { Pool } from "pg";
import { loadConfig, type Config } from "../../src/config.js";
import { createPool } from "../../src/db/pool.js";
import { indexerConfig, provisionAppRole, provisionIndexerRoles, runtimeConfig } from "../../src/db/roles.js";
import { runMigrations } from "../../src/db/migrate.js";
import { startPostgres } from "./db.js";

export interface TestDb {
  container: StartedPostgreSqlContainer;
  cfg: Config;
  /** The owner role (the test container's superuser): migrations, seeding, inspection. */
  pool: Pool;
  /** The `witan_app` role, which is what the running server uses: forced row-level security applies. */
  app: Pool;
  /** The config of the projection rebuild: `witan_indexer` for the item store, `witan_keyring_indexer` for the keyring. */
  indexerCfg: Config;
  /** The `witan_indexer` role. */
  indexer: Pool;
  stop(): Promise<void>;
}

export const APP_TEST_PASSWORD = "app-role-test-pw";
export const INDEXER_TEST_PASSWORD = "indexer-role-test-pw";

/** A migrated Postgres for one test file. */
export async function startTestDb(extraEnv: Record<string, string> = {}, opts: { hostPort?: number; verboseLog?: boolean; image?: string; diskMb?: number } = {}): Promise<TestDb> {
  const container = await startPostgres(opts.hostPort, { verboseLog: opts.verboseLog === true, ...(opts.image ? { image: opts.image } : {}), ...(opts.diskMb ? { diskMb: opts.diskMb } : {}) });
  // The keyring is its own database in the same container; the migration runner creates it.
  const keyring = new URL(container.getConnectionUri());
  keyring.pathname = "/witan_keyring";
  const cfg = loadConfig({
    WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
    DATABASE_URL: container.getConnectionUri(),
    WITAN_KEYRING_DATABASE_URL: keyring.toString(),
    WITAN_APP_DB_PASSWORD: APP_TEST_PASSWORD,
    WITAN_INDEXER_DB_PASSWORD: INDEXER_TEST_PASSWORD,
    ...extraEnv,
  });
  await runMigrations(cfg);
  await provisionAppRole(cfg);
  await provisionIndexerRoles(cfg);
  const pool = createPool(cfg);
  const app = createPool(runtimeConfig(cfg));
  const indexerCfg = indexerConfig(cfg) as Config;
  const indexer = createPool(indexerCfg);
  return {
    container,
    cfg,
    pool,
    app,
    indexerCfg,
    indexer,
    async stop() {
      await indexer.end().catch(() => undefined);
      await app.end().catch(() => undefined);
      await pool.end().catch(() => undefined);
      await container.stop().catch(() => undefined);
    },
  };
}
