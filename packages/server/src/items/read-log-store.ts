// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The read log store (schema `readlog`), as startup recreates it when it is missing (REQ-SEC-071 item 4: the marker check comes first, then a missing
// store is created, and a pause has already started if versions exist). This is the DDL of migrations 0010, 0011, 0014, 0082, 0087 and 0089 for that schema, in one place
// the startup can run; `test/items/restore-pause.test.ts` compares a recreated store with the migrated one, so the two cannot drift apart unseen.
import type pg from "pg";

const KIND_CHECK = "check (kind in ('read', 'request', 'listed'))";
const KIND_COLUMN = `kind text not null default 'read' ${KIND_CHECK}`;

const STATEMENTS = [
  "create schema if not exists readlog",
  `create table if not exists readlog.entries (
    person_handle text not null,
    version_id text not null,
    recorded_scope_id text not null,
    read_at timestamptz not null default now(),
    ${KIND_COLUMN}
  ) partition by range (read_at)`,
  `create table if not exists readlog.marker (
    singleton boolean primary key default true check (singleton),
    marker bytea not null check (length(marker) >= 16)
  )`,
  // As migration 0089: no planner statistics of a `bytea` column.
  "alter table readlog.marker alter column marker set statistics 0",
  `create or replace function readlog.ensure_partitions() returns int language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  slot timestamptz := to_timestamp(floor(extract(epoch from now()) / 1800) * 1800);
  made int := 0;
  lo timestamptz;
  part text;
begin
  for i in 0..12 loop
    lo := slot + i * interval '30 minutes';
    part := 'entries_p' || to_char(lo at time zone 'UTC', 'YYYYMMDD"T"HH24MI');
    if to_regclass(format('readlog.%I', part)) is null then
      execute format('create table readlog.%I partition of readlog.entries for values from (%L) to (%L)', part, lo, lo + interval '30 minutes');
      made := made + 1;
    end if;
  end loop;
  return made;
end $$`,
  `create or replace function readlog.purge() returns int language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  w int;
  r record;
  removed int := 0;
begin
  select window_seconds into w from public.read_log_state;
  for r in
    select c.oid::regclass as rel,
           substring(pg_get_expr(c.relpartbound, c.oid) from 'TO \\(''([^'']+)''\\)')::timestamptz as upper_bound
      from pg_inherits i join pg_class c on c.oid = i.inhrelid
     where i.inhparent = 'readlog.entries'::regclass
  loop
    if r.upper_bound is not null and r.upper_bound < now() - make_interval(secs => w) then
      execute format('drop table %s', r.rel);
      removed := removed + 1;
    end if;
  end loop;
  return removed;
end $$`,
  "revoke all on function readlog.ensure_partitions() from public",
  "revoke all on function readlog.purge() from public",
  "grant usage on schema readlog to witan_app",
  "grant select, insert on readlog.entries to witan_app",
  "grant execute on function readlog.ensure_partitions() to witan_app",
  "grant execute on function readlog.purge() to witan_app",
  "alter table readlog.entries enable row level security",
  "alter table readlog.entries force row level security",
  "drop policy if exists readlog_entries_app_select on readlog.entries",
  "drop policy if exists readlog_entries_app_insert on readlog.entries",
  "create policy readlog_entries_app_select on readlog.entries for select to witan_app using (person_handle = current_setting('witan.person', true))",
  "create policy readlog_entries_app_insert on readlog.entries for insert to witan_app with check (person_handle = current_setting('witan.person', true))",
];

/** Whether the read log store's entries table exists. */
export async function readLogStoreExists(c: pg.ClientBase): Promise<boolean> {
  return (await c.query<{ r: string | null }>("select to_regclass('readlog.entries')::text as r")).rows[0]?.r != null;
}

/**
 * Adds the kind of an entry to a store that has none: an earlier release that starts on a database which already records migration 0082 creates the store
 * as it knew it, and the migration does not run again. The entries that are there count as reads. In the same way a store that knows no `listed` entry gets the
 * check of migration 0087. Runs as the owner role.
 */
export async function ensureEntryKind(c: pg.ClientBase): Promise<void> {
  const { rowCount } = await c.query("select 1 from pg_attribute where attrelid = 'readlog.entries'::regclass and attname = 'kind' and not attisdropped");
  if (rowCount === 0) {
    await c.query(`alter table readlog.entries add column if not exists ${KIND_COLUMN}`);
    return;
  }
  const { rows } = await c.query<{ def: string }>("select pg_get_constraintdef(oid) as def from pg_constraint where conrelid = 'readlog.entries'::regclass and conname = 'entries_kind_check'");
  if (rows[0]?.def.includes("'listed'") !== true) {
    await c.query(`alter table readlog.entries drop constraint if exists entries_kind_check, add constraint entries_kind_check ${KIND_CHECK}`);
  }
}

/** Creates what is missing of the read log store, in one transaction. Runs as the owner role. A store that is whole is left as it is. */
export async function recreateReadLogStore(c: pg.ClientBase): Promise<void> {
  await c.query("begin");
  try {
    for (const sql of STATEMENTS) await c.query(sql);
    await c.query("commit");
  } catch (e) {
    await c.query("rollback").catch(() => undefined);
    throw e;
  }
}
