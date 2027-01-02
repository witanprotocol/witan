// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The read log's housekeeping (REQ-CRYPT-118). Task 5 adds `record`. Expiry drops whole 30-minute partitions through `readlog.purge()`,
// which takes no argument: W comes from `read_log_state` (the item store) and "now" from the database clock.
import { randomBytes } from "node:crypto";
import pg from "pg";
import type { Pool, PoolClient } from "pg";
import type { Clock } from "../clock.js";
import { ensureEntryKind, readLogStoreExists, recreateReadLogStore } from "./read-log-store.js";
import type { Config } from "../config.js";

type Db = Pick<Pool | PoolClient, "query">;

export interface ReadEntry {
  versionId: string;
  recordedScopeId: string;
  /**
   * `request`: a proposal shown while its declassification is open, or a source of it (REQ-SEC-070 item 5). Counts as a read; never shown as a source.
   * `listed`: only the title was shown (REQ-SEC-084). It is no read: a later version keeps its scope alone (`items/listed.ts`).
   */
  kind?: "read" | "request" | "listed";
  /** A source that was removed already when the page was made: nothing of it is shown, and an erase of it has nothing left to wait for. */
  removed?: boolean;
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
  // `witan_hold_reads` keeps an erase of these versions out until the commit, and fails when one was erased since the request looked (REQ-SEC-070 item 7).
  await db.query(`with held as materialized (select witan_hold_reads($5::text[]) as ok)
    insert into readlog.entries (person_handle, version_id, recorded_scope_id, kind) select $1, v, s, k from held, unnest($2::text[], $3::text[], $4::text[]) as t(v, s, k) where held.ok`, [
    person,
    entries.map((e) => e.versionId),
    entries.map((e) => e.recordedScopeId),
    entries.map((e) => e.kind ?? "read"),
    entries.filter((e) => !e.removed).map((e) => e.versionId),
  ]);
}

/**
 * The versions returned to this person within W (the database clock and the setting row, never an argument): each version read, with the scope it was
 * recorded against the last time, and besides it every scope a version was recorded under with the kind `request`. Through any agent: the log is keyed by the
 * person (REQ-SEC-035). An unknown kind counts as `read` (REQ-SEC-070 items 1 and 5); a `listed` entry is left out and takes no part (REQ-SEC-084 item 2).
 */
export async function recentReads(db: Db, person: string): Promise<Array<{ versionId: string; recordedScopeId: string; kind: "read" | "request" }>> {
  const { rows } = await db.query<{ version_id: string; recorded_scope_id: string; request: boolean }>(
    `with recent as materialized (
       select e.version_id, e.recorded_scope_id, e.read_at, e.kind = 'request' as request
         from readlog.entries e, read_log_state s
        where e.person_handle = $1 and e.kind <> 'listed' and e.read_at > now() - make_interval(secs => s.window_seconds)
     )
     (select distinct on (version_id) version_id, recorded_scope_id, request from recent where not request order by version_id, read_at desc)
     union all
     select distinct version_id, recorded_scope_id, request from recent where request`,
    [person],
  );
  return rows.map((r) => ({ versionId: r.version_id, recordedScopeId: r.recorded_scope_id, kind: r.request ? "request" : "read" }));
}

/** The versions of which this person saw the title alone within W, with every scope each was recorded under (REQ-SEC-084 item 3 (a)). */
export async function recentListed(db: Db, person: string): Promise<Array<{ versionId: string; recordedScopeId: string }>> {
  const { rows } = await db.query<{ version_id: string; recorded_scope_id: string }>(
    `select distinct e.version_id, e.recorded_scope_id from readlog.entries e, read_log_state s
      where e.person_handle = $1 and e.kind = 'listed' and e.read_at > now() - make_interval(secs => s.window_seconds)`,
    [person],
  );
  return rows.map((r) => ({ versionId: r.version_id, recordedScopeId: r.recorded_scope_id }));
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

/** Removes the copies of the sources and listed scopes of erased versions once they are past a day (REQ-SEC-070 item 7). */
export async function dropErasedSources(db: Db): Promise<number> {
  const { rows } = await db.query<{ n: number }>("select witan_drop_erased_sources() as n");
  return rows[0]?.n ?? 0;
}

/** Removes the delete links that are past their time (REQ-WRT-027). */
export async function dropDeleteLinks(db: Db): Promise<number> {
  const { rows } = await db.query<{ n: number }>("select witan_drop_delete_links() as n");
  return rows[0]?.n ?? 0;
}

/** Test hooks of the pause start: the crash order of REQ-SEC-071 item 6 is tested by failing between its two halves. */
export interface PauseHooks {
  /** Runs after the resume time and the item store marker are stored, before the read log store's marker is replaced. */
  afterResumeStored?: () => void | Promise<void>;
}

/** Whether calls that create a version are paused now: the stored resume time is after the server clock (REQ-SEC-071 item 5). */
export async function writesPausedUntil(db: Db, clock: Clock): Promise<Date | null> {
  const { rows } = await db.query<{ resume_at: Date | null }>("select resume_at from read_log_state");
  const at = rows[0]?.resume_at ?? null;
  return at !== null && at.getTime() > clock.now().getTime() ? at : null;
}

const newMarker = (): Buffer => randomBytes(16);

async function readLogMarker(c: pg.Client): Promise<Buffer | null> {
  const there = await c.query<{ r: string | null }>("select to_regclass('readlog.marker')::text as r");
  if (there.rows[0]?.r == null) return null;
  const { rows } = await c.query<{ marker: Buffer }>("select marker from readlog.marker");
  return rows[0]?.marker ?? null;
}

async function setReadLogMarker(c: pg.Client, marker: Buffer): Promise<void> {
  // Part of a pause start or of the first initialisation only (REQ-SEC-071 item 4).
  await c.query("create schema if not exists readlog");
  await c.query("create table if not exists readlog.marker (singleton boolean primary key default true check (singleton), marker bytea not null check (length(marker) >= 16))");
  await c.query("insert into readlog.marker (singleton, marker) values (true, $1) on conflict (singleton) do update set marker = excluded.marker", [marker]);
}

const EMPTIED_BY_A_RESTORE = [
  "public.erased_sources", // only used together with the read log, which is gone (REQ-SEC-070 item 7)
  "public.delete_links", // a link that was used since the backup could work again
  "public.restore_confirmations", // a refusal since the backup is not in it, so an answer before it could still count (REQ-SEC-053)
  "public.restore_requests",
] as const;

/**
 * Starts the write pause (REQ-SEC-071 items 5, 6). The resume time is the longer of the stored one and now plus the window in the item store, so a
 * pause that starts while another is in force never shortens it. Order: resume time and the item store's new marker in one transaction, then the
 * read log store's marker. A failure between them leaves the stored resume time in force and the markers unequal, so the next start pauses again.
 */
/** Exported for `src/cli/restore.ts` only (import scan in `test/audit/restore.test.ts`): `witan restore` starts the pause by the same path as a startup that detects a restore. */
export async function startPause(c: pg.Client, clock: Clock, log: (m: string) => void, hooks: PauseHooks): Promise<Date> {
  const marker = newMarker();
  await c.query("begin");
  let resume: Date;
  try {
    const { rows } = await c.query<{ window_seconds: number; resume_at: Date | null }>("select window_seconds, resume_at from read_log_state for update");
    const row = rows[0];
    if (!row) throw new Error("read_log_state has no row");
    const fresh = new Date(clock.now().getTime() + row.window_seconds * 1000);
    resume = row.resume_at !== null && row.resume_at.getTime() > fresh.getTime() ? row.resume_at : fresh;
    await c.query("update read_log_state set resume_at = $1, marker = $2", [resume, marker]);
    // A store from an earlier release that is restored has not all of them yet. In one statement, because one of them refers to another.
    const there = (await c.query<{ t: string }>("select t from unnest($1::text[]) t where to_regclass(t) is not null", [[...EMPTIED_BY_A_RESTORE]])).rows.map((r) => r.t);
    if (there.length > 0) await c.query(`truncate ${there.join(", ")}`);
    await c.query("commit");
  } catch (e) {
    await c.query("rollback").catch(() => undefined);
    throw e;
  }
  await hooks.afterResumeStored?.();
  await setReadLogMarker(c, marker);
  log(`witan: writes are paused until ${resume.toISOString()}. A restore of the item store, or a missing or replaced read log store, was detected.`);
  return resume;
}

/**
 * REQ-SEC-071 item 4, at every startup before a tool call is served: with versions in the item store, the two markers must both be present and equal,
 * otherwise the pause starts. With no version there is nothing to launder from, so both markers are (re)initialised and nothing pauses.
 */
async function checkMarkers(c: pg.Client, clock: Clock, log: (m: string) => void, hooks: PauseHooks): Promise<void> {
  const versions = (await c.query<{ any: boolean }>("select exists (select 1 from item_versions) as any")).rows[0]?.any === true;
  const own = (await c.query<{ marker: Buffer | null }>("select marker from read_log_state")).rows[0]?.marker ?? null;
  const other = await readLogMarker(c);
  const equal = own !== null && other !== null && own.equals(other);
  if (equal) return;
  if (!versions) {
    const marker = newMarker();
    await c.query("update read_log_state set marker = $1", [marker]);
    await setReadLogMarker(c, marker);
    return;
  }
  await startPause(c, clock, log, hooks);
}

/**
 * At startup, on the owner connection and before any key check: make sure the partitions exist, drop the expired ones, say when a configured window
 * is ignored (REQ-SEC-072 item 2), and check the markers (REQ-SEC-071). A server that then refuses to start has still removed what expired
 * (REQ-CRYPT-118 item 3). W is never written here: after setup the stored setting is the only source.
 */
export async function readLogStartup(cfg: Config, clock: Clock, log: (m: string) => void = () => undefined, hooks: PauseHooks = {}): Promise<void> {
  const c = new pg.Client({ connectionString: cfg.databaseUrl, connectionTimeoutMillis: 5000 });
  await c.connect();
  try {
    // REQ-SEC-071 item 4: the markers are checked first, so a missing read log store starts the pause before anything creates a new, empty one.
    await checkMarkers(c, clock, log, hooks);
    if (!(await readLogStoreExists(c))) {
      await recreateReadLogStore(c);
      log("witan: the read log store was missing and has been created again, empty.");
    }
    await ensureEntryKind(c);
    await ensurePartitions(c);
    await purge(c);
    await dropErasedSources(c);
    await dropDeleteLinks(c);
    const stored = (await c.query<{ window_seconds: number }>("select window_seconds from read_log_state")).rows[0]?.window_seconds;
    if (cfg.readLogWindowSeconds !== undefined && stored !== undefined && cfg.readLogWindowSeconds !== stored) {
      log("witan: WITAN_READ_LOG_WINDOW_SECONDS differs from the stored observation window and is ignored. Only an admin changes the window after setup.");
    }
  } finally {
    await c.end().catch(() => undefined);
  }
}

/** Calls `ensure_partitions`, `purge`, `dropDeleteLinks` and `dropErasedSources` on a timer. A failure is logged without detail and retried at the next tick. */
export function startReadLogMaintenance(db: Db, log: (m: string) => void, intervalMs = MAINTENANCE_INTERVAL_MS): { stop(): void } {
  const timer = setInterval(() => {
    void (async () => {
      try {
        await ensurePartitions(db);
        // A lowered observation window whose time has come is applied before the purge reads the window (REQ-SEC-072 item 3, REQ-CRYPT-118 item 3).
        await db.query("select public.witan_apply_observation_window()");
        await purge(db);
      } catch {
        log("read log maintenance failed; will retry");
      }
      // Each on its own: a read log that cannot be purged does not keep the links, or the copies past their hour (REQ-SEC-070 item 7).
      try {
        await dropDeleteLinks(db);
      } catch {
        log("removing the links to delete a note failed; will retry");
      }
      try {
        await dropErasedSources(db);
      } catch {
        log("removing the copied sources of deleted notes failed; will retry");
      }
    })();
  }, intervalMs);
  timer.unref();
  return { stop: () => clearInterval(timer) };
}
