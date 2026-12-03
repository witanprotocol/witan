-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Task 9b (BP-24): the observation window and the restore pause live in the ITEM STORE, so a restore of the item store brings them back
-- (REQ-SEC-071 item 5, REQ-SEC-072); the read log store (schema `readlog`) keeps only its own marker. The window moves out of `readlog.settings`.
create table read_log_state (
  singleton boolean primary key default true check (singleton),
  -- The observation window W (REQ-SEC-035, 072), default 8 hours. The server accepts 1 to 24 hours (config and setup enforce it); the table floor of
  -- 60 seconds exists only so tests with the owner connection can use a short window.
  window_seconds int not null default 28800 check (window_seconds >= 60),
  -- The item store's read log marker (REQ-SEC-071 item 4): at least 128 random bits, equal to `readlog.marker.marker` when no restore happened.
  marker bytea check (marker is null or length(marker) >= 16),
  -- The write pause (REQ-SEC-071 items 5, 6): while the server clock is before this time, calls that create a version are `unavailable`. Never shortened.
  resume_at timestamptz
);
insert into read_log_state (singleton, window_seconds) select true, window_seconds from readlog.settings;

-- The request path reads the window (the laundering filter) and the pause time; only the owner role writes the table.
revoke all on read_log_state from public;
grant select (window_seconds, resume_at) on read_log_state to witan_app;

-- The read log store's marker (REQ-SEC-071 item 4). In the `readlog` schema, which a logical dump of the item store leaves out.
create table readlog.marker (
  singleton boolean primary key default true check (singleton),
  marker bytea not null check (length(marker) >= 16)
);

-- Expiry follows the window in force, now read from the item store. Still no argument; "now" is the database clock.
create or replace function readlog.purge() returns int language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  w int;
  r record;
  removed int := 0;
begin
  select window_seconds into w from public.read_log_state;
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

drop table readlog.settings;

-- The stale-wrap sweep (REQ-CRYPT-032 item 4) needs to know, for a data key ID, the committed state of its version, which the app role cannot see
-- without a request context. Returns the columns a wrap's AAD binds and nothing else, for the IDs it is given (a data key ID is a random secret).
create function witan_dek_states(ids text[]) returns table (dek_id text, version_id text, scope_id text, scope_kind text, status text, writer_handle text, target_scope_id text)
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select v.dek_id, v.id, v.scope_id, v.scope_kind, v.status, v.writer_handle, v.target_scope_id from public.item_versions v where v.dek_id = any (ids)
$$;
revoke all on function witan_dek_states(text[]) from public;
grant execute on function witan_dek_states(text[]) to witan_app;

-- Down Migration
drop function witan_dek_states(text[]);
create table readlog.settings (
  singleton boolean primary key default true check (singleton),
  window_seconds int not null default 28800 check (window_seconds >= 60)
);
insert into readlog.settings (singleton, window_seconds) select true, window_seconds from read_log_state;
grant select on readlog.settings to witan_app;
create or replace function readlog.purge() returns int language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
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
drop table readlog.marker;
drop table read_log_state;
