-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- What a later write learns from a version that is gone (REQ-SEC-070 item 7). The checks of a write need the source snapshot of every version its writer read in the
-- observation window. When such a version is erased its snapshot goes with it, so the erase keeps a copy here, apart from the tombstone, for the longest window
-- there is. The checks then give the result they would give without the delete. The copy holds version IDs, scope IDs and kinds, never a title or content.
-- `version_id` is no foreign key: the copy is apart from the tombstone, whose row a later erasure may remove.
-- It takes the place of the entries that an erase used to add to the read log: no entry is added or changed by an erase any more.
create table erased_sources (
  version_id text not null,
  source_version_id text not null,
  recorded_scope_id text not null,
  via_version_id text,
  kind text not null check (kind in ('declared', 'observed', 'chain', 'request')),
  kept_at timestamptz not null default now()
);
create index erased_sources_version on erased_sources (version_id);
create index erased_sources_kept on erased_sources (kept_at);
revoke all on erased_sources from public;
alter table erased_sources enable row level security;
alter table erased_sources force row level security;

-- As in migration 0012, with the copies: for the same people and the same versions as before the erase. (plpgsql, so that
-- this migration also runs on an item store that was restored without its read log store.)
create or replace function witan_source_rows(ids text[]) returns setof version_sources language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
begin
  return query
  select s.version_id, s.source_version_id, s.recorded_scope_id, s.via_version_id, s.kind
    from (
      select r.version_id, r.source_version_id, r.recorded_scope_id, r.via_version_id, r.kind from public.version_sources r where r.version_id = any (ids)
      union all
      select e.version_id, e.source_version_id, e.recorded_scope_id, e.via_version_id, e.kind from public.erased_sources e where e.version_id = any (ids)
    ) s
   where nullif(current_setting('witan.person', true), '') is not null
     and (
       exists (
         select 1 from public.item_versions v
          where v.id = s.version_id and v.scope_kind = 'private' and v.writer_handle = current_setting('witan.person', true)
       )
       or exists (
         select 1 from readlog.entries e
          where e.version_id = s.version_id and e.person_handle = current_setting('witan.person', true)
       )
     );
end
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

-- Makes these versions tombstones. The caller has decided that they may go and holds their rows; only the functions that do so call this. A row of another version
-- that names one of them stays as it is: it holds the ID only.
create function witan_erase_rows(ids text[], at timestamptz, action text, actor text, agent text, via text) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  with gone as (
    delete from public.version_sources s where s.version_id = any (ids) returning s.version_id, s.source_version_id, s.recorded_scope_id, s.via_version_id, s.kind
  )
  insert into public.erased_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind) select * from gone;
  delete from search.entries where version_id = any (ids);
  delete from public.version_citations where version_id = any (ids);
  delete from public.declassifications where proposal_version_id = any (ids);
  delete from public.proposals where version_id = any (ids);
  update public.item_versions v
     set status = 'erased', target_scope_id = null, target_scope_kind = null, agent_client_id = null, agent_level = null, agent_name = null, agent_written = null,
         trust_level = null, version_number = null, supersedes = null, approver_handle = null, body = null, erased_at = at, erase_action_id = action
   where v.id = any (ids);
  insert into public.version_events (version_id, event, actor_handle, agent_client_id, at, channel) select i, 'delete', actor, agent, at, via from unnest(ids) as t(i) order by i;
end
$$;
revoke all on function witan_erase_rows(text[], timestamptz, text, text, text, text) from public;

-- The erase of one's own private or waiting version with its earlier drafts, as in migration 0088. Returns how many were erased: 0 when the caller may not, and then
-- nothing changed.
create or replace function witan_erase_version(vid text, at timestamptz, action text, via text, agent text) returns int language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  ids text[];
begin
  select coalesce(array_agg(l.id), '{}') into ids from public.witan_erase_lock(vid) l;
  if cardinality(ids) > 0 then
    perform public.witan_erase_rows(ids, at, action, current_setting('witan.person', true), agent, via);
  end if;
  return cardinality(ids);
end
$$;
drop function witan_erase_keep_reads(text);

-- Down Migration
create function witan_erase_keep_reads(vid text) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  with recursive gone as materialized (
    select g.i from public.witan_removed_versions((select array_agg(distinct s.source_version_id) from public.version_sources s where s.version_id = vid)) as g(i)
  ),
  readers as (
    select e.person_handle, max(e.read_at) as read_at
      from readlog.entries e, public.read_log_state s
     where e.version_id = vid and e.read_at > now() - make_interval(secs => s.window_seconds)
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
end
$$;
revoke all on function witan_erase_keep_reads(text) from public;
create or replace function witan_erase_version(vid text, at timestamptz, action text, via text, agent text) returns int language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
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
drop function witan_erase_rows(text[], timestamptz, text, text, text, text);
drop function witan_drop_erased_sources();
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
          where e.version_id = s.version_id and e.person_handle = current_setting('witan.person', true)
       )
     )
$$;
drop table erased_sources;
