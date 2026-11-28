// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { runner } from "node-pg-migrate";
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
}
