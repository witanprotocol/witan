// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import type { Pool } from "pg";
import { loadConfig, type Config } from "../../src/config.js";
import { createPool } from "../../src/db/pool.js";
import { provisionAppRole, runtimeConfig } from "../../src/db/roles.js";
import { runMigrations } from "../../src/db/migrate.js";
import { startPostgres } from "./db.js";

export interface TestDb {
  container: StartedPostgreSqlContainer;
  cfg: Config;
  /** The owner role (the test container's superuser): migrations, seeding, inspection. */
  pool: Pool;
  /** The `witan_app` role, which is what the running server uses: forced row-level security applies. */
  app: Pool;
  stop(): Promise<void>;
}

export const APP_TEST_PASSWORD = "app-role-test-pw";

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
    WITAN_APP_DB_PASSWORD: APP_TEST_PASSWORD,
    ...extraEnv,
  });
  await runMigrations(cfg);
  await provisionAppRole(cfg);
  const pool = createPool(cfg);
  const app = createPool(runtimeConfig(cfg));
  return {
    container,
    cfg,
    pool,
    app,
    async stop() {
      await app.end().catch(() => undefined);
      await pool.end().catch(() => undefined);
      await container.stop().catch(() => undefined);
    },
  };
}
