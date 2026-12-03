// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The read log's housekeeping (REQ-CRYPT-118). Task 5 adds `record`. Expiry drops whole 30-minute partitions through `readlog.purge()`,
// which takes no argument: W comes from `readlog.settings` and "now" from the database clock.
import pg from "pg";
import type { Pool, PoolClient } from "pg";
import type { Config } from "../config.js";

type Db = Pick<Pool | PoolClient, "query">;

export interface ReadEntry {
  versionId: string;
  recordedScopeId: string;
}

/**
 * The scope a read is recorded against (REQ-SEC-070 item 1, REQ-SEC-052): the version's own scope at that time, or for a `pending` version of
 * another writer its target scope, because that is where its content will be visible if it is published.
 */
export function recordedScope(v: { scopeId: string; status: string; writerHandle: string; targetScopeId: string | null }, reader: string): string {
  return v.status === "pending" && v.writerHandle !== reader && v.targetScopeId !== null ? v.targetScopeId : v.scopeId;
}

/**
 * Records what a result carries, in the request's own transaction, under the request's person handle (the row-level security insert policy
 * allows no other). The caller commits before it sends the result, and sends nothing if this throws (REQ-SEC-070 items 1 and 2).
 */
export async function record(db: Db, person: string, entries: readonly ReadEntry[]): Promise<void> {
  if (entries.length === 0) return;
  await db.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) select $1, v, s from unnest($2::text[], $3::text[]) as t(v, s)", [
    person,
    entries.map((e) => e.versionId),
    entries.map((e) => e.recordedScopeId),
  ]);
}

/**
 * The versions returned to this person within W (the database clock and the setting row, never an argument), each with the scope it was recorded
 * against the last time. Through any agent: the log is keyed by the person (REQ-SEC-035).
 */
export async function recentReads(db: Db, person: string): Promise<Map<string, string>> {
  const { rows } = await db.query<{ version_id: string; recorded_scope_id: string }>(
    `select distinct on (e.version_id) e.version_id, e.recorded_scope_id
       from readlog.entries e, readlog.settings s
      where e.person_handle = $1 and e.read_at > now() - make_interval(secs => s.window_seconds)
      order by e.version_id, e.read_at desc`,
    [person],
  );
  return new Map(rows.map((r) => [r.version_id, r.recorded_scope_id]));
}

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
