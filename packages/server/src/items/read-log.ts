// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The read log's housekeeping (REQ-CRYPT-118). Task 5 adds `record`. Expiry drops whole 30-minute partitions through `readlog.purge()`,
// which takes no argument: W comes from `readlog.settings` and "now" from the database clock.
import pg from "pg";
import type { Pool, PoolClient } from "pg";
import type { Config } from "../config.js";

type Db = Pick<Pool | PoolClient, "query">;

/** The server runs both every 15 minutes: an entry then leaves the storage files at most 45 minutes after it passes W. */
export const MAINTENANCE_INTERVAL_MS = 15 * 60_000;

export async function ensurePartitions(db: Db): Promise<number> {
  const { rows } = await db.query<{ n: number }>("select readlog.ensure_partitions() as n");
  return rows[0]?.n ?? 0;
}

export async function purge(db: Db): Promise<number> {
  const { rows } = await db.query<{ n: number }>("select readlog.purge() as n");
  return rows[0]?.n ?? 0;
}

/**
 * At startup, on the owner connection and before any key check: set W from the configuration, make sure the partitions exist and drop the
 * expired ones. A server that then refuses to start has still removed what expired (REQ-CRYPT-118 item 3).
 */
export async function readLogStartup(cfg: Config): Promise<void> {
  const c = new pg.Client({ connectionString: cfg.databaseUrl, connectionTimeoutMillis: 5000 });
  await c.connect();
  try {
    await c.query("update readlog.settings set window_seconds = $1", [cfg.readLogWindowSeconds]);
    await ensurePartitions(c);
    await purge(c);
  } finally {
    await c.end().catch(() => undefined);
  }
}

/** Calls `ensure_partitions` and `purge` on a timer. A failure is logged without detail and retried at the next tick. */
export function startReadLogMaintenance(db: Db, log: (m: string) => void, intervalMs = MAINTENANCE_INTERVAL_MS): { stop(): void } {
  const timer = setInterval(() => {
    void (async () => {
      try {
        await ensurePartitions(db);
        await purge(db);
      } catch {
        log("read log maintenance failed; will retry");
      }
    })();
  }, intervalMs);
  timer.unref();
  return { stop: () => clearInterval(timer) };
}
