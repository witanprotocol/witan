-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The item store (REQ-ITEM-*, REQ-PROV-*, REQ-CRYPT-020 to 025, 118, 124). Class M columns in the clear for filtering and joins; the title,
-- content, label and external citations of a version are one sealed `body`. No unique index on any content hash (REQ-AUTHZ-037).

-- Roles are cluster-wide and also created by the keyring migration; whichever runs first makes them.
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'witan_app') then create role witan_app nologin; end if;
end $$;

create table item_versions (
  id text primary key,
  item_id text not null,
  org_id text not null,
  scope_id text not null,
  -- Carried next to the id so the checks below need no join; the pair is a foreign key, so it cannot disagree with `scopes`.
  scope_kind text not null,
  status text not null check (status in ('private', 'pending', 'published', 'superseded', 'withheld', 'erased')),
  target_scope_id text,
  target_scope_kind text,
  writer_handle text not null,
  agent_client_id text,
  agent_level text check (agent_level in ('A1', 'A2', 'A3', 'A4')),
  agent_name text,
  agent_written boolean not null,
  trust_level text not null check (trust_level in ('unreviewed', 'reviewed')),
  version_number int check (version_number >= 1),
  supersedes text references item_versions (id),
  approver_handle text,
  approved_at timestamptz,
  created_at timestamptz not null default now(),
  -- The data key of this version (item_data_keys in the keyring). A version without one reads as erased (REQ-CRYPT-058).
  dek_id text not null unique,
  body bytea not null,
  foreign key (scope_id, scope_kind) references scopes (id, kind),
  foreign key (target_scope_id, target_scope_kind) references scopes (id, kind),
  -- REQ-ITEM-012: pending means the writer's private scope plus a group or org target; any other status has no target.
  check ((status = 'pending') = (target_scope_id is not null)),
  check (target_scope_kind is null or target_scope_kind in ('group', 'org')),
  check ((target_scope_id is null) = (target_scope_kind is null)),
  check (status <> 'pending' or scope_kind = 'private'),
  -- REQ-ITEM-011, 022: a private scope never holds a published version and numbers nothing, and holds only unreviewed content.
  check (scope_kind <> 'private' or (status <> 'published' and version_number is null and trust_level = 'unreviewed')),
  check (status <> 'published' or (scope_kind <> 'private' and version_number is not null))
);
create index item_versions_item on item_versions (item_id);
create index item_versions_scope_status on item_versions (scope_id, status);
create index item_versions_writer on item_versions (writer_handle);

-- Declared order of the citations of a version (REQ-PROV-*). Item citations name a version; external citation content is inside the body.
create table version_citations (
  version_id text not null references item_versions (id),
  position int not null check (position >= 0),
  kind text not null check (kind in ('item', 'external')),
  cited_version_id text references item_versions (id),
  primary key (version_id, position),
  check ((kind = 'item') = (cited_version_id is not null))
);

-- The effective source set and the full source chain of a version, with each source's scope when it was recorded (REQ-PROV-004 to 013).
create table version_sources (
  version_id text not null references item_versions (id),
  source_version_id text not null,
  recorded_scope_id text not null,
  via_version_id text,
  kind text not null check (kind in ('declared', 'observed', 'chain')),
  -- One row per edge (REQ-SEC-059): a source reached through two different members keeps both edges, because the removed-source walk follows the
  -- edge of the removed member, not just the ancestor. A direct row has no via; a chain row always has one.
  constraint version_sources_edge unique nulls not distinct (version_id, source_version_id, via_version_id),
  check ((kind = 'chain') = (via_version_id is not null))
);
create index version_sources_source on version_sources (source_version_id);

create table version_events (
  id bigint generated always as identity primary key,
  version_id text not null references item_versions (id),
  event text not null,
  actor_handle text,
  at timestamptz not null default now()
);
create function version_events_append_only() returns trigger language plpgsql as $$
begin
  raise exception 'version_events is append-only';
end $$;
create trigger version_events_no_change before update or delete on version_events for each row execute function version_events_append_only();
create trigger version_events_no_truncate before truncate on version_events for each statement execute function version_events_append_only();

-- Created for every proposal (a T2 write) so slice 2b needs no data migration.
create table proposals (
  version_id text primary key references item_versions (id),
  writer_handle text not null,
  target_scope_id text not null references scopes (id),
  state text not null default 'open' check (state in ('open', 'approved', 'rejected', 'withdrawn')),
  created_at timestamptz not null default now(),
  decided_at timestamptz,
  decided_by text
);

-- Content-free (REQ-CRYPT-044, REQ-AUTHZ-043): what failed and which key, aggregated per key and hour. No item content, no reader.
create table integrity_alerts (
  id bigint generated always as identity primary key,
  kind text not null,
  key_id text not null default '',
  hour timestamptz not null,
  occurrences int not null default 1,
  unique (kind, key_id, hour)
);

-- The read log (REQ-CRYPT-118, REQ-SEC-070): logged and crash-safe, in its own schema so a dump leaves it out, range-partitioned by read time into
-- 30-minute partitions with no default partition. Expiry drops whole partitions; no role gets update, delete or truncate on the table.
create schema readlog;

create table readlog.entries (
  person_handle text not null,
  version_id text not null,
  recorded_scope_id text not null,
  read_at timestamptz not null default now()
) partition by range (read_at);

-- One row. Only the owner role can write it (the observation window W, REQ-SEC-035, default 8 hours; the floor of 60 seconds is for tests).
create table readlog.settings (
  singleton boolean primary key default true check (singleton),
  window_seconds int not null default 28800 check (window_seconds >= 60)
);
insert into readlog.settings (singleton) values (true);

-- Creates the partitions for the current half hour and the next six hours. Takes no argument and reads the database clock.
create function readlog.ensure_partitions() returns int language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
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
end $$;

-- Removes every partition whose upper bound is older than W. The only path that removes entries. No argument: W comes from the settings row and
-- "now" from the database clock, so no caller can shorten the window or wipe recent reads.
create function readlog.purge() returns int language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  w int;
  r record;
  removed int := 0;
begin
  select window_seconds into w from readlog.settings;
  for r in
    select c.oid::regclass as rel,
           substring(pg_get_expr(c.relpartbound, c.oid) from 'TO \(''([^'']+)''\)')::timestamptz as upper_bound
      from pg_inherits i join pg_class c on c.oid = i.inhrelid
     where i.inhparent = 'readlog.entries'::regclass
  loop
    if r.upper_bound is not null and r.upper_bound < now() - make_interval(secs => w) then
      execute format('drop table %s', r.rel);
      removed := removed + 1;
    end if;
  end loop;
  return removed;
end $$;

revoke all on function readlog.ensure_partitions() from public;
revoke all on function readlog.purge() from public;
grant usage on schema readlog to witan_app;
grant select, insert on readlog.entries to witan_app;
grant select on readlog.settings to witan_app;
grant execute on function readlog.ensure_partitions() to witan_app;
grant execute on function readlog.purge() to witan_app;

select readlog.ensure_partitions();

-- Down Migration
drop schema readlog cascade;
drop table integrity_alerts;
drop table proposals;
drop table version_events;
drop function version_events_append_only();
drop table version_sources;
drop table version_citations;
drop table item_versions;
