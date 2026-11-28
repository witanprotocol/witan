// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import type { Config } from "../config.js";

export type Pool = pg.Pool;

export interface PoolOptions {
  /** Client-side deadline per query. The connection of a query that hits it is destroyed. */
  queryTimeoutMs?: number;
  /** Server-side deadline per statement (error 57014). */
  statementTimeoutMs?: number;
}

export function createPool(cfg: Config, opts: PoolOptions = {}): pg.Pool {
  const pool = new pg.Pool({
    connectionString: cfg.databaseUrl,
    max: 10,
    connectionTimeoutMillis: 2000,
    statement_timeout: opts.statementTimeoutMs ?? 10_000,
    // Client-side deadline: covers a stalled network path where the server never answers. pg rejects the
    // query and pool.query then releases the client with an error, which destroys the connection.
    query_timeout: opts.queryTimeoutMs ?? 12_000,
  });
  // An idle client dying (database restart) must not crash the process.
  pool.on("error", () => undefined);
  return pool;
}
