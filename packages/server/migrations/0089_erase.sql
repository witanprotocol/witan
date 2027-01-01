-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Erasing a version (T7; REQ-ERA-001 to 003, 010, 011, REQ-CRYPT-054, REQ-SEC-070 item 7). The row stays as a tombstone, everything else of the version goes.

-- A tombstone holds its ID, the identifier of its chain, its org and scope, its status, its times, its events by handle and the writer's handle, which is the
-- handle of those events. `dek_id` stays until the data key is destroyed, so that a server that stops in between still knows which key that is.
alter table item_versions
  alter column body drop not null,
  alter column dek_id drop not null,
  alter column trust_level drop not null,
  alter column agent_written drop not null,
  add column erased_at timestamptz,
  add column erase_action_id text,
  add constraint item_versions_tombstone check (
    case when status = 'erased' then
      body is null and trust_level is null and agent_written is null and agent_client_id is null and agent_level is null and agent_name is null
      and version_number is null and supersedes is null and approver_handle is null and erased_at is not null and erase_action_id is not null
    else
      body is not null and dek_id is not null and trust_level is not null and agent_written is not null and erased_at is null and erase_action_id is null
    end
  );
-- How the resumer finds the versions of an action. It holds the ID too, so that an erase is an update of a unique key: a transaction that still sees the version as
-- it was cannot take even the weakest lock on it any more (`witan_hold_reads` below).
create unique index item_versions_erase_action on item_versions (id, erase_action_id);
create index item_versions_erase_pending on item_versions (erase_action_id) where erase_action_id is not null and dek_id is not null;

-- The last number each note gave out in a scope (REQ-ITEM-022). A tombstone has no number, so the versions that are left cannot tell it. Kept by the trigger,
-- whoever publishes; no role is granted anything here.
create table item_numbers (
  item_id text not null,
  scope_id text not null references scopes (id),
  last_number int not null check (last_number >= 1),
  primary key (item_id, scope_id)
);
revoke all on item_numbers from public;
insert into item_numbers (item_id, scope_id, last_number)
  select item_id, scope_id, max(version_number) from item_versions where version_number is not null group by item_id, scope_id;

create function item_numbers_keep() returns trigger language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  insert into public.item_numbers as n (item_id, scope_id, last_number) values (new.item_id, new.scope_id, new.version_number)
    on conflict (item_id, scope_id) do update set last_number = greatest(n.last_number, excluded.last_number);
  return null;
end
$$;
revoke all on function item_numbers_keep() from public;
create trigger item_versions_keep_number after insert or update of version_number, scope_id on item_versions
  for each row when (new.version_number is not null) execute function item_numbers_keep();

-- As in migration 0088, with the number from the counter.
create or replace function witan_next_version(vid text, sid text) returns int language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select 1 + coalesce((select n.last_number from public.item_numbers n where n.item_id = v.item_id and n.scope_id = sid), 0)
    from public.item_versions v
    left join public.item_versions p on p.id = v.supersedes
   where v.id = vid and sid = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
     and (v.supersedes is null or p.scope_kind = 'private' or (p.status = 'published' and p.scope_id = sid))
$$;

-- Reads and erases of one version take turns (REQ-SEC-070 item 7). A read calls this in the statement that writes its read log entries, and keeps the lock until it
-- commits; an erase takes the same lock alone. So the erase finds the entries of every read before it, and a read after it fails here and returns nothing.
-- That read may see the version as it was before the erase: it then finds the row's key changed (40001), without waiting for any other change of the row.
create function witan_hold_reads(ids text[]) returns boolean language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform pg_advisory_xact_lock_shared(hashtextextended('witan.erase.' || i, 0)) from (select distinct t.i from unnest(ids) as t(i) order by t.i) as o(i);
  perform 1 from public.item_versions v where v.id = any (ids) order by v.id for key share skip locked;
  if exists (select 1 from public.item_versions v where v.id = any (ids) and v.status = 'erased') then
    raise exception 'a version of this read was erased' using errcode = '40001';
  end if;
  return true;
end
$$;
revoke all on function witan_hold_reads(text[]) from public;
grant execute on function witan_hold_reads(text[]) to witan_app;

-- Locks a version the caller may erase, with the earlier drafts that go with it (REQ-TOOL-901), and returns what the erase needs of each, never a body: the version
-- named, then each one it replaced, as long as it is the caller's own and in their private scope, whatever its status there. The walk stops at the first that is
-- not, so nothing behind a shared or an erased version is reached; `predecessor` of the last row names it. No row when the version named is not the caller's to
-- erase, as for an unknown ID. `witan.private_scope` is set only when the agent may read the private scope too.
create function witan_erase_lock(vid text) returns table (id text, org_id text, scope_id text, scope_kind text, status text, writer_handle text, target_scope_id text, dek_id text, predecessor text)
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  cur text := vid;
  v public.item_versions;
  ids text[] := '{}';
begin
  while cur is not null and cur <> all (ids) loop
    select * into v from public.item_versions x
     where x.id = cur and x.status in ('private', 'pending', 'superseded') and x.scope_kind = 'private'
       and x.writer_handle = current_setting('witan.person', true) and x.scope_id = current_setting('witan.private_scope', true)
       for update;
    exit when not found;
    ids := ids || cur;
    cur := v.supersedes;
    return query select v.id, v.org_id, v.scope_id, v.scope_kind, v.status, v.writer_handle, v.target_scope_id, v.dek_id, v.supersedes;
  end loop;
  -- The rows first and then these locks, as a withdraw takes them, and in the order of a read. A read holds them and never waits for a row, so the two cannot
  -- block each other.
  perform pg_advisory_xact_lock(hashtextextended('witan.erase.' || i, 0)) from (select t.i from unnest(ids) as t(i) order by t.i) as o(i);
end
$$;
revoke all on function witan_erase_lock(text) from public;
grant execute on function witan_erase_lock(text) to witan_app;

-- What a later write learns from a version that is gone (REQ-SEC-070 item 7). The checks of a write need the source snapshot and the listed scopes of every version its
-- writer read in the observation window. When such a version is erased they go with it, so the erase keeps a copy here, apart from the tombstone, for the longest
-- window there is. The checks then give the result they would give without the delete. The copy holds version IDs, scope IDs and kinds, never a title or content. A
-- row of the kind `listed` is a listed scope (REQ-SEC-084): it names no source. An erase adds no entry to the read log and changes none.
-- `version_id` is no foreign key: the copy is apart from the tombstone, whose row a later erasure may remove.
create table erased_sources (
  version_id text not null,
  source_version_id text,
  recorded_scope_id text not null,
  via_version_id text,
  kind text not null check (kind in ('declared', 'observed', 'chain', 'request', 'listed')),
  kept_at timestamptz not null default now(),
  check ((kind = 'listed') = (source_version_id is null))
);
create index erased_sources_version on erased_sources (version_id);
create index erased_sources_kept on erased_sources (kept_at);
revoke all on erased_sources from public;
alter table erased_sources enable row level security;
alter table erased_sources force row level security;

-- As in migration 0087, with the copies: for the same people and the same versions as before the erase. A title is no read, so who saw the title alone gets nothing.
-- (plpgsql, so that this migration also runs on an item store that was restored without its read log store.)
create or replace function witan_source_rows(ids text[]) returns setof version_sources language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
begin
  return query
  select s.version_id, s.source_version_id, s.recorded_scope_id, s.via_version_id, s.kind
    from (
      select r.version_id, r.source_version_id, r.recorded_scope_id, r.via_version_id, r.kind from public.version_sources r where r.version_id = any (ids)
      union all
      select e.version_id, e.source_version_id, e.recorded_scope_id, e.via_version_id, e.kind from public.erased_sources e where e.version_id = any (ids) and e.kind <> 'listed'
    ) s
   where nullif(current_setting('witan.person', true), '') is not null
     and (
       exists (
         select 1 from public.item_versions v
          where v.id = s.version_id and v.scope_kind = 'private' and v.writer_handle = current_setting('witan.person', true)
       )
       or exists (
         select 1 from readlog.entries e
          where e.version_id = s.version_id and e.person_handle = current_setting('witan.person', true) and e.kind <> 'listed'
       )
     );
end
$$;
create or replace function witan_own_listed_scopes(ids text[]) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select distinct l.scope_id
    from (
      select x.version_id, x.scope_id from public.version_listed_scopes x where x.version_id = any (ids)
      union all
      select e.version_id, e.recorded_scope_id from public.erased_sources e where e.version_id = any (ids) and e.kind = 'listed'
    ) l
    join public.item_versions v on v.id = l.version_id
   where v.scope_kind = 'private'
     and nullif(current_setting('witan.person', true), '') is not null and v.writer_handle = current_setting('witan.person', true)
$$;

-- Removes the copies that are older than the longest observation window, 24 hours. Five minutes more, because `kept_at` is the start of a transaction and a read
-- just before its end still counts for the whole window. No argument, so that no caller can shorten the time.
create function witan_drop_erased_sources() returns int language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  n int;
begin
  delete from public.erased_sources where kept_at < now() - interval '24 hours 5 minutes';
  get diagnostics n = row_count;
  return n;
end
$$;
revoke all on function witan_drop_erased_sources() from public;
grant execute on function witan_drop_erased_sources() to witan_app;

-- The erase itself, for the versions `witan_erase_lock` locks: every row that is a part of one goes, its row becomes a tombstone, and a `delete` event names the
-- writer and the agent. A row of another version that names one of them stays as it is: it holds the ID only. Returns how many were erased: 0 when the caller may
-- not, and then nothing changed.
create function witan_erase_version(vid text, at timestamptz, action text, via text, agent text) returns int language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  ids text[];
begin
  select coalesce(array_agg(l.id), '{}') into ids from public.witan_erase_lock(vid) l;
  if cardinality(ids) = 0 then
    return 0;
  end if;
  with gone as (
    delete from public.version_sources s where s.version_id = any (ids) returning s.version_id, s.source_version_id, s.recorded_scope_id, s.via_version_id, s.kind
  ),
  titles as (
    delete from public.version_listed_scopes l where l.version_id = any (ids) returning l.version_id, l.scope_id
  )
  insert into public.erased_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind)
    select * from gone union all select t.version_id, null, t.scope_id, null, 'listed' from titles t;
  delete from search.entries where version_id = any (ids);
  delete from public.version_citations where version_id = any (ids);
  delete from public.declassifications where proposal_version_id = any (ids);
  delete from public.proposals where version_id = any (ids);
  update public.item_versions v
     set status = 'erased', target_scope_id = null, target_scope_kind = null, agent_client_id = null, agent_level = null, agent_name = null, agent_written = null,
         trust_level = null, version_number = null, supersedes = null, approver_handle = null, body = null, erased_at = at, erase_action_id = action
   where v.id = any (ids);
  insert into public.version_events (version_id, event, actor_handle, agent_client_id, at, channel)
    select i, 'delete', current_setting('witan.person', true), agent, at, via from unnest(ids) as t(i) order by i;
  return cardinality(ids);
end
$$;
revoke all on function witan_erase_version(text, timestamptz, text, text, text) from public;
grant execute on function witan_erase_version(text, timestamptz, text, text, text) to witan_app;

-- The versions of an action whose data key may still exist, and the last step: the tombstone no longer names the key.
create function witan_erase_unfinished(action text) returns table (id text, dek_id text) language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select v.id, v.dek_id from public.item_versions v where v.erase_action_id = action and v.status = 'erased' and v.dek_id is not null order by v.id
$$;
revoke all on function witan_erase_unfinished(text) from public;
grant execute on function witan_erase_unfinished(text) to witan_app;
create function witan_erase_key_gone(action text, vid text) returns void language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update public.item_versions v set dek_id = null where v.id = vid and v.erase_action_id = action and v.status = 'erased'
$$;
revoke all on function witan_erase_key_gone(text, text) from public;
grant execute on function witan_erase_key_gone(text, text) to witan_app;

-- The system reject of migration 0054 also answers for a version that this transaction erased: another writer who has it as a source read it while it was
-- pending, so its erasure sends their waiting versions back like a rejection does (REQ-SEC-051).
create or replace function witan_changed_in_this_transaction(vid text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (
    select 1 from public.item_versions v
     where v.id = vid and v.status in ('private', 'erased') and v.scope_kind = 'private' and v.target_scope_id is null
       and v.xmin::text::bigint = (pg_current_xact_id()::text::bigint % 4294967296)
  )
$$;

-- The rows of a rebuild batch, only for versions that are still to be indexed. The version's row is held while its text goes in, so a delete or a replacement waits and
-- then removes the row, or came first and leaves nothing to add.
create function search.add_entries(ids text[], words tsvector[], vectors text[]) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  live text[];
begin
  select coalesce(array_agg(l.id), '{}') into live
    from (select v.id from public.item_versions v where v.id = any (ids) and v.status in ('private', 'pending', 'published') order by v.id for share) as l;
  insert into search.entries (version_id, tsv, embedding)
    select x.id, x.w, x.v::public.vector from unnest(ids, words, vectors) as x(id, w, v) where x.id = any (live)
    on conflict (version_id) do nothing;
end
$$;
revoke all on function search.add_entries(text[], tsvector[], text[]) from public;
grant execute on function search.add_entries(text[], tsvector[], text[]) to witan_indexer;

-- Down Migration
drop function search.add_entries(text[], tsvector[], text[]);
create or replace function witan_changed_in_this_transaction(vid text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (
    select 1 from public.item_versions v
     where v.id = vid and v.status = 'private' and v.target_scope_id is null
       and v.xmin::text::bigint = (pg_current_xact_id()::text::bigint % 4294967296)
  )
$$;
drop function witan_erase_key_gone(text, text);
drop function witan_erase_unfinished(text);
drop function witan_erase_version(text, timestamptz, text, text, text);
drop function witan_drop_erased_sources();
create or replace function witan_own_listed_scopes(ids text[]) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select distinct l.scope_id
    from public.version_listed_scopes l join public.item_versions v on v.id = l.version_id
   where l.version_id = any (ids) and v.scope_kind = 'private'
     and nullif(current_setting('witan.person', true), '') is not null and v.writer_handle = current_setting('witan.person', true)
$$;
set local check_function_bodies = off; -- a restored item store has no read log store yet
create or replace function witan_source_rows(ids text[]) returns setof version_sources language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select s.*
    from public.version_sources s
   where s.version_id = any (ids)
     and nullif(current_setting('witan.person', true), '') is not null
     and (
       exists (
         select 1 from public.item_versions v
          where v.id = s.version_id and v.scope_kind = 'private' and v.writer_handle = current_setting('witan.person', true)
       )
       or exists (
         select 1 from readlog.entries e
          where e.version_id = s.version_id and e.person_handle = current_setting('witan.person', true) and e.kind <> 'listed'
       )
     )
$$;
set local check_function_bodies = on;
drop table erased_sources;
drop function witan_erase_lock(text);
drop function witan_hold_reads(text[]);
create or replace function witan_next_version(vid text, sid text) returns int language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select 1 + coalesce((select max(x.version_number) from public.item_versions x where x.item_id = v.item_id and x.scope_id = sid and x.id <> v.id), 0)
    from public.item_versions v
    left join public.item_versions p on p.id = v.supersedes
   where v.id = vid and sid = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
     and (v.supersedes is null or p.scope_kind = 'private' or (p.status = 'published' and p.scope_id = sid))
$$;
drop trigger item_versions_keep_number on item_versions;
drop function item_numbers_keep();
drop table item_numbers;
drop index item_versions_erase_pending;
drop index item_versions_erase_action;
alter table item_versions drop constraint item_versions_tombstone;
alter table item_versions drop column erased_at, drop column erase_action_id;
-- A store that holds a tombstone cannot go back: this stops there.
alter table item_versions alter column body set not null, alter column dek_id set not null, alter column trust_level set not null, alter column agent_written set not null;
