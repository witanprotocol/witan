// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import type { Config } from "../config.js";

export type Pool = pg.Pool;

export function createPool(cfg: Config): pg.Pool {
  const pool = new pg.Pool({
    connectionString: cfg.databaseUrl,
    max: 10,
    connectionTimeoutMillis: 2000,
    statement_timeout: 10_000,
  });
  // An idle client dying (database restart) must not crash the process.
  pool.on("error", () => undefined);
  return pool;
}
