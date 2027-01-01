-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- A write or proposal with a target and the delete of one of its sources take turns (REQ-SEC-038, REQ-SEC-051), and a correction of a version that is gone is told so.

-- As in migration 0056, for every source but the writer's own private ones: also a shared version that the writer wrote themselves, and also one of the chain, which
-- a delete reaches too (REQ-SEC-059). The cascade of a delete holds the rows of what it hides or returns until it
-- commits, and it looks again after its locks. So a proposal either waits for it and sees its sources as they are then, or commits first and is found.
create or replace function witan_lock_proposal_sources(vid text) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  writer text;
begin
  select v.writer_handle into writer from public.item_versions v
   where v.id = vid and v.status in ('private', 'pending') and v.writer_handle = current_setting('witan.person', true);
  if not found then
    raise exception 'lock proposal sources: not a version of the caller' using errcode = '42501';
  end if;
  perform 1 from public.item_versions x
    where x.id in (select s.source_version_id from public.version_sources s where s.version_id = vid)
      and not (x.scope_kind = 'private' and x.writer_handle = writer)
    order by x.id for share;
end
$$;

-- As in migration 0040, with the status of the corrected version.
drop function witan_predecessor_scope(text);
create function witan_predecessor_scope(vid text) returns table (scope_id text, scope_kind text, status text) language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select p.scope_id, p.scope_kind, p.status
    from public.item_versions v
    join public.item_versions p on p.id = v.supersedes
   where v.id = vid and v.writer_handle = current_setting('witan.person', true) and v.scope_id = current_setting('witan.own_scope', true)
$$;
revoke all on function witan_predecessor_scope(text) from public;
grant execute on function witan_predecessor_scope(text) to witan_app;

-- What the removed-source walk has to know of each recorded source (REQ-SEC-059): whether it passes, which is `published` or `superseded` in every place recorded for it;
-- the group or org scope that it was hidden in or deleted from; and the numbers of two events, its last approval or restore and its write. The numbers are in the order in
-- which the server recorded the events, so no clock is compared. That holds as long as the counter of `version_events` caches none.
create index version_events_version on version_events (version_id);
create function witan_source_facts(ids text[], scopes text[]) returns table (id text, passes boolean, gone_from text, let_through bigint, written bigint)
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select q.i, coalesce(bool_and(v.scope_id = q.s and v.status in ('published', 'superseded') and v.scope_kind <> 'private'), false),
         max(v.scope_id) filter (where v.status in ('withheld', 'erased') and v.scope_kind <> 'private'),
         (select max(e.id) from public.version_events e where e.version_id = q.i and e.event in ('approve', 'restore')),
         (select max(e.id) from public.version_events e where e.version_id = q.i and e.event = 'write')
    from unnest(ids, scopes) as q(i, s) left join public.item_versions v on v.id = q.i group by q.i
$$;
revoke all on function witan_source_facts(text[], text[]) from public;
grant execute on function witan_source_facts(text[], text[]) to witan_app;

-- The definition of migration 0087, and with a source of the kind `request` the steward is a member too of the scope that a direct source was hidden in or deleted from
-- (REQ-SEC-036, 037): that scope counts as recorded.
create or replace function witan_declass_qualifying(vid text, recorded text) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  with direct as materialized (
    select distinct r.recorded_scope_id as sc
      from public.version_sources r
     where r.version_id = vid and r.kind <> 'chain'
       and exists (select 1 from public.version_sources q where q.version_id = vid and q.kind = 'request')
       and not exists (select 1 from public.scopes rs where rs.id = r.recorded_scope_id and rs.kind in ('org', 'private'))
    union
    select l.scope_id
      from public.version_listed_scopes l
     where l.version_id = vid
       and exists (select 1 from public.version_sources q where q.version_id = vid and q.kind = 'request')
    union
    select g.scope_id
      from public.version_sources r join public.item_versions g on g.id = r.source_version_id
     where r.version_id = vid and r.kind <> 'chain' and g.status in ('withheld', 'erased') and g.scope_kind = 'group'
       and exists (select 1 from public.version_sources q where q.version_id = vid and q.kind = 'request')
  )
  select p.person_handle
    from public.persons p
    join public.users u on u.person_id = p.id and u.status = 'active'
   where (
           exists (select 1 from public.scopes s where s.id = recorded and s.kind = 'org') and u.is_admin
           or exists (select 1 from public.scope_stewards st where st.scope_id = recorded and st.person_id = p.id)
         )
     and (
           exists (select 1 from public.scopes s where s.id = recorded and s.kind = 'org')
           or exists (
                select 1 from public.scope_groups sg join public.group_members gm on gm.group_id = sg.group_id
                 where sg.scope_id = recorded and gm.person_id = p.id
              )
         )
     and not exists (
           select 1
             from public.declassifications d
             join public.scopes ds on ds.id = d.recorded_scope_id
            where d.proposal_version_id = vid and d.state <> 'void' and d.recorded_scope_id <> recorded and ds.kind <> 'org'
              and not exists (
                    select 1 from public.scope_groups sg join public.group_members gm on gm.group_id = sg.group_id
                     where sg.scope_id = d.recorded_scope_id and gm.person_id = p.id
                  )
         )
     and not exists (
           select 1 from direct
            where not exists (
                    select 1 from public.scope_groups sg join public.group_members gm on gm.group_id = sg.group_id
                     where sg.scope_id = direct.sc and gm.person_id = p.id
                  )
         )
   order by p.person_handle
$$;

-- Down Migration
create or replace function witan_declass_qualifying(vid text, recorded text) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  with direct as materialized (
    select distinct r.recorded_scope_id as sc
      from public.version_sources r
     where r.version_id = vid and r.kind <> 'chain'
       and exists (select 1 from public.version_sources q where q.version_id = vid and q.kind = 'request')
       and not exists (select 1 from public.scopes rs where rs.id = r.recorded_scope_id and rs.kind in ('org', 'private'))
    union
    select l.scope_id
      from public.version_listed_scopes l
     where l.version_id = vid
       and exists (select 1 from public.version_sources q where q.version_id = vid and q.kind = 'request')
  )
  select p.person_handle
    from public.persons p
    join public.users u on u.person_id = p.id and u.status = 'active'
   where (
           exists (select 1 from public.scopes s where s.id = recorded and s.kind = 'org') and u.is_admin
           or exists (select 1 from public.scope_stewards st where st.scope_id = recorded and st.person_id = p.id)
         )
     and (
           exists (select 1 from public.scopes s where s.id = recorded and s.kind = 'org')
           or exists (
                select 1 from public.scope_groups sg join public.group_members gm on gm.group_id = sg.group_id
                 where sg.scope_id = recorded and gm.person_id = p.id
              )
         )
     and not exists (
           select 1
             from public.declassifications d
             join public.scopes ds on ds.id = d.recorded_scope_id
            where d.proposal_version_id = vid and d.state <> 'void' and d.recorded_scope_id <> recorded and ds.kind <> 'org'
              and not exists (
                    select 1 from public.scope_groups sg join public.group_members gm on gm.group_id = sg.group_id
                     where sg.scope_id = d.recorded_scope_id and gm.person_id = p.id
                  )
         )
     and not exists (
           select 1 from direct
            where not exists (
                    select 1 from public.scope_groups sg join public.group_members gm on gm.group_id = sg.group_id
                     where sg.scope_id = direct.sc and gm.person_id = p.id
                  )
         )
   order by p.person_handle
$$;
drop function witan_source_facts(text[], text[]);
drop index version_events_version;
drop function witan_predecessor_scope(text);
create function witan_predecessor_scope(vid text) returns table (scope_id text, scope_kind text) language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select p.scope_id, p.scope_kind
    from public.item_versions v
    join public.item_versions p on p.id = v.supersedes
   where v.id = vid and v.writer_handle = current_setting('witan.person', true) and v.scope_id = current_setting('witan.own_scope', true)
$$;
revoke all on function witan_predecessor_scope(text) from public;
grant execute on function witan_predecessor_scope(text) to witan_app;
create or replace function witan_lock_proposal_sources(vid text) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  writer text;
begin
  select v.writer_handle into writer from public.item_versions v
   where v.id = vid and v.status in ('private', 'pending') and v.writer_handle = current_setting('witan.person', true);
  if not found then
    raise exception 'lock proposal sources: not a version of the caller' using errcode = '42501';
  end if;
  perform 1 from public.item_versions x
    where x.id in (select s.source_version_id from public.version_sources s where s.version_id = vid) and x.writer_handle <> writer
    order by x.id for share;
end
$$;
