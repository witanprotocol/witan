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
  /** Pool size. Default 10. The audit head pool uses 1. */
  max?: number;
  /** How long a request waits for a free connection before it fails. Default 2000. */
  connectionTimeoutMs?: number;
}

export function createPool(cfg: Config, opts: PoolOptions = {}): pg.Pool {
  const pool = new pg.Pool({
    connectionString: cfg.databaseUrl,
    max: opts.max ?? 10,
    connectionTimeoutMillis: opts.connectionTimeoutMs ?? 2000,
    statement_timeout: opts.statementTimeoutMs ?? 10_000,
    // A transaction left open and idle (a request stuck outside the database, a connection nobody returned) is ended by the server, so it cannot hold
    // locks and a snapshot, or a pool slot, for ever. Requests wait for the embedder before they open a transaction, so this is a safety net.
    idle_in_transaction_session_timeout: 30_000,
    // Client-side deadline: covers a stalled network path where the server never answers. pg rejects the
    // query and pool.query then releases the client with an error, which destroys the connection.
    query_timeout: opts.queryTimeoutMs ?? 12_000,
  });
  // An idle client dying (database restart) must not crash the process.
  pool.on("error", () => undefined);
  return pool;
}
