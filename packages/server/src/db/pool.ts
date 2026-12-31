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
  /** Pool size. Default 10, of which the searches take up to 6 (`SEARCHES_AT_ONCE` in `search/queue.ts`): change the two together. The audit head pool uses 1. */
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

/** `transaction_timeout` exists from Postgres 17 (server_version_num 170000). */
export const transactionTimeoutSupported = (serverVersionNum: number): boolean => serverVersionNum >= 170_000;

/** Whether the server behind `databaseUrl` knows `transaction_timeout`. */
export async function serverSupportsTransactionTimeout(databaseUrl: string): Promise<boolean> {
  const client = new pg.Client({ connectionString: databaseUrl });
  await client.connect();
  try {
    const { rows } = await client.query<{ server_version_num: string }>("show server_version_num");
    return transactionTimeoutSupported(Number(rows[0]?.server_version_num));
  } finally {
    await client.end();
  }
}

/**
 * The connection pool of version transitions (Task 1, Cass I4): the item-store transaction of a transition stays open across the keyring step, so
 * the server ends it at `cfg.transition.transactionTimeoutSeconds` (`transaction_timeout`, Postgres 17 and later). The statement deadline stays at
 * its usual value: only the whole transaction is given the longer bound. The pool is built from the runtime (app role) configuration: a transition runs
 * under forced row-level security like every other request, and no owner connection exists once the server runs.
 */
export function createTransitionPool(cfg: Config, opts: { serverTimeout?: boolean } = {}): pg.Pool {
  const serverTimeout = opts.serverTimeout ?? true;
  const pool = new pg.Pool({
    connectionString: cfg.databaseUrl,
    max: 4,
    connectionTimeoutMillis: 2000,
    statement_timeout: 10_000,
    idle_in_transaction_session_timeout: 30_000,
    query_timeout: 12_000,
    // Before Postgres 17 the server does not know `transaction_timeout` and refuses every connection that sets it (fix round 1, item 15, Cass N4): the
    // startup check says so in the log, and only the elapsed-time check of the transition then bounds it.
    ...(serverTimeout ? { options: `-c transaction_timeout=${cfg.transition.transactionTimeoutSeconds * 1000}` } : {}),
  });
  pool.on("error", () => undefined);
  return pool;
}
