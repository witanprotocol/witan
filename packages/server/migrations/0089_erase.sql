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

-- What the readers of a version keep of it when it goes (REQ-SEC-070 item 7), each under the time of their newest entry for it inside the observation window:
-- its owner every direct source, under its recorded scope and with its kind; every reader the removed versions that the walk of REQ-SEC-059 reaches from it. A source
-- recorded in a private scope is left out of the second part, as the chain leaves it out (REQ-SEC-059 item 2): no steward could ever confirm it.
-- A title is no read (REQ-SEC-084): who saw the title alone keeps none of these. The owner also keeps what the version hands on as listed scopes (REQ-SEC-084 item 3):
-- its own, and, when they saw its title alone, the scopes of its sources. Each is an entry of the kind `listed` for the version itself under that scope, so no
-- source is named as seen.
-- (plpgsql, so that this migration also runs on an item store that was restored without its read log store.)
create function witan_erase_keep_reads(vid text) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  with recursive gone as materialized (
    select g.i from public.witan_removed_versions((select array_agg(distinct s.source_version_id) from public.version_sources s where s.version_id = vid)) as g(i)
  ),
  readers as (
    select e.person_handle, max(e.read_at) as read_at
      from readlog.entries e, public.read_log_state s
     where e.version_id = vid and e.kind <> 'listed' and e.read_at > now() - make_interval(secs => s.window_seconds)
       and not exists (select 1 from public.actions_in_progress a where a.kind = 'person.erase' and a.state = 'running' and a.subject_handle = e.person_handle)
     group by e.person_handle
  ),
  direct as (
    select s.source_version_id as id, s.recorded_scope_id as sc, s.kind from public.version_sources s where s.version_id = vid and s.kind <> 'chain'
  ),
  reached (id, sc) as (
    select d.id, d.sc from direct d
    union
    select c.source_version_id, c.recorded_scope_id
      from reached r
      join public.version_sources c on c.version_id = vid and c.kind = 'chain' and c.via_version_id = r.id
     where r.id in (select i from gone)
  )
  insert into readlog.entries (person_handle, version_id, recorded_scope_id, read_at, kind)
    select r.person_handle, d.id, d.sc, r.read_at, case d.kind when 'request' then 'request' else 'read' end
      from readers r
      join public.item_versions v on v.id = vid
      join public.scopes o on o.id = v.scope_id and o.kind = 'private' and o.owner_handle = r.person_handle
     cross join direct d
    union
    select r.person_handle, x.id, x.sc, r.read_at, 'read'
      from readers r
     cross join reached x
     where x.id in (select i from gone)
       and not exists (select 1 from public.scopes p where p.id = x.sc and p.kind = 'private');
  insert into readlog.entries (person_handle, version_id, recorded_scope_id, read_at, kind)
    select e.person_handle, vid, l.sc, max(e.read_at), 'listed'
      from public.item_versions v
      join public.scopes o on o.id = v.scope_id and o.kind = 'private'
      join readlog.entries e on e.version_id = v.id and e.person_handle = o.owner_handle
     cross join public.read_log_state s
      join (
        select y.scope_id as sc, false as of_title from public.version_listed_scopes y where y.version_id = vid
        union all
        select distinct r.recorded_scope_id, true from public.version_sources r where r.version_id = vid and r.kind <> 'chain'
      ) as l on l.sc <> v.scope_id and (not l.of_title or e.kind = 'listed')
     where v.id = vid and e.read_at > now() - make_interval(secs => s.window_seconds)
       and not exists (select 1 from public.actions_in_progress a where a.kind = 'person.erase' and a.state = 'running' and a.subject_handle = e.person_handle)
     group by e.person_handle, l.sc;
end
$$;
revoke all on function witan_erase_keep_reads(text) from public;

-- The erase itself, for the versions `witan_erase_lock` locks: every row that is a part of one goes, its row becomes a tombstone, and a `delete` event names the
-- writer and the agent. The oldest goes first, so that a reader of a later one also keeps what was behind a draft it was built on. A row of another version that
-- names one of them stays as it is: it holds the ID only. Returns how many were erased: 0 when the caller may not, and then nothing changed.
create function witan_erase_version(vid text, at timestamptz, action text, via text, agent text) returns int language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  person text := current_setting('witan.person', true);
  one text;
  n int := 0;
begin
  for one in select l.id from public.witan_erase_lock(vid) with ordinality as l order by l.ordinality desc loop
    perform public.witan_erase_keep_reads(one);
    delete from search.entries where version_id = one;
    delete from public.version_sources where version_id = one;
    delete from public.version_citations where version_id = one;
    delete from public.version_listed_scopes where version_id = one;
    delete from public.declassifications where proposal_version_id = one;
    delete from public.proposals where version_id = one;
    update public.item_versions v
       set status = 'erased', target_scope_id = null, target_scope_kind = null, agent_client_id = null, agent_level = null, agent_name = null, agent_written = null,
           trust_level = null, version_number = null, supersedes = null, approver_handle = null, body = null, erased_at = at, erase_action_id = action
     where v.id = one;
    insert into public.version_events (version_id, event, actor_handle, agent_client_id, at, channel) values (one, 'delete', person, agent, at, via);
    n := n + 1;
  end loop;
  return n;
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
drop function witan_erase_keep_reads(text);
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
