// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Test build only. The database clock stays the only clock for `read_at`, the window filter and the purge. To cross the window, a forward
// clock jump re-times read log entries by whole partitions, never by row: an UPDATE or DELETE would leave the old tuple in the current
// partition, which is what a physical-copy search looks for (REQ-CRYPT-118 item 3, TC-CRYPT-017). Runs on the seam's own owner pool.
import type { Pool, PoolClient } from "pg";

/**
 * The read audit's retention step at the moved clock (TC-CRYPT-023 (b)). Its own step goes by the date of the database, which the seam cannot move, and the
 * day of a record is bound to its seal, so records cannot be re-timed: the owner's functions of the two migrations are run with the date the clock shows.
 */
export async function expireReadAuditAt(pool: Pool, keyring: Pool | undefined, now: Date): Promise<void> {
  const today = now.toISOString().slice(0, 10);
  await pool.query("select witan_read_audit_expire_at($1)", [today]);
  await keyring?.query("select witan_read_audit_destroy_keys_at($1)", [today]);
}

export const SLOT_MS = 30 * 60_000;

export const slotStart = (d: Date): Date => new Date(Math.floor(d.getTime() / SLOT_MS) * SLOT_MS);

/** The same naming as `readlog.ensure_partitions()`: `entries_p` plus the UTC start of the slot. */
export function partitionName(slot: Date): string {
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  return `entries_p${p(slot.getUTCFullYear(), 4)}${p(slot.getUTCMonth() + 1)}${p(slot.getUTCDate())}T${p(slot.getUTCHours())}${p(slot.getUTCMinutes())}`;
}

type Db = Pick<Pool | PoolClient, "query">;

/** Creates the partition of the half hour containing `at`, if it does not exist. The DDL text is built by `format`, values as parameters. */
export async function createPartition(db: Db, at: Date): Promise<void> {
  const slot = slotStart(at);
  const { rows } = await db.query<{ ddl: string }>(
    "select format('create table if not exists readlog.%I partition of readlog.entries for values from (%L) to (%L)', $1::text, $2::timestamptz, $3::timestamptz) as ddl",
    [partitionName(slot), slot.toISOString(), new Date(slot.getTime() + SLOT_MS).toISOString()],
  );
  await db.query(rows[0]?.ddl ?? "");
}

/**
 * A forward jump of `jumpMs` makes every entry look `jumpMs` older. In one owner transaction: lock the table, copy the rows to a temporary
 * table that drops at commit, drop every partition (each drop unlinks its file at commit), create the partitions the shifted rows need,
 * insert the rows back with `read_at - jump`, make sure the coming partitions exist, commit; then run `readlog.purge()`.
 * A backward jump moves nothing.
 */
export async function retimeReadLog(pool: Pool, jumpMs: number): Promise<void> {
  if (!(jumpMs > 0)) return;
  const c = await pool.connect();
  try {
    await c.query("begin");
    await c.query("lock table readlog.entries in access exclusive mode");
    await c.query(
      "create temporary table readlog_retime on commit drop as select person_handle, version_id, recorded_scope_id, read_at, kind from readlog.entries",
    );
    const parts = await c.query<{ rel: string }>(
      "select c.oid::regclass::text as rel from pg_inherits i join pg_class c on c.oid = i.inhrelid where i.inhparent = 'readlog.entries'::regclass",
    );
    for (const p of parts.rows) await c.query(`drop table ${p.rel}`);
    const slots = await c.query<{ at: Date }>(
      "select distinct to_timestamp(floor(extract(epoch from read_at - $1 * interval '1 millisecond') / 1800) * 1800) as at from readlog_retime",
      [jumpMs],
    );
    for (const s of slots.rows) await createPartition(c, s.at);
    await c.query(
      "insert into readlog.entries (person_handle, version_id, recorded_scope_id, read_at, kind) select person_handle, version_id, recorded_scope_id, read_at - $1 * interval '1 millisecond', kind from readlog_retime",
      [jumpMs],
    );
    await c.query("select readlog.ensure_partitions()");
    await c.query("commit");
  } catch (e) {
    await c.query("rollback").catch(() => undefined);
    throw e;
  } finally {
    c.release();
  }
  await pool.query("select readlog.purge()");
}
