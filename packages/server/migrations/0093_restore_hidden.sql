-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Bringing back a hidden version (REQ-SEC-053, 059, 082): who may see it, who has to agree, and the request that waits for them.

-- As in migration 0091, and whether the server has a row of the source at all. Without one it does not know where the source was (REQ-SEC-053).
drop function witan_source_facts(text[], text[]);
create function witan_source_facts(ids text[], scopes text[]) returns table (id text, known boolean, passes boolean, gone_from text, let_through bigint, written bigint)
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select q.i, bool_or(v.id is not null), coalesce(bool_and(v.scope_id = q.s and v.status in ('published', 'superseded') and v.scope_kind <> 'private'), false),
         max(v.scope_id) filter (where v.status in ('withheld', 'erased') and v.scope_kind <> 'private'),
         (select max(e.id) from public.version_events e where e.version_id = q.i and e.event in ('approve', 'restore')),
         (select max(e.id) from public.version_events e where e.version_id = q.i and e.event = 'write')
    from unnest(ids, scopes) as q(i, s) left join public.item_versions v on v.id = q.i group by q.i
$$;
revoke all on function witan_source_facts(text[], text[]) from public;
grant execute on function witan_source_facts(text[], text[]) to witan_app;

-- The request to bring back a hidden version: one row for a version, whether it is open or not. `checked` holds the sources that somebody had to look at, each as its version
-- and a place, and `counted` the places that who agrees must be a member of. IDs only.
create table restore_requests (
  version_id text primary key references item_versions (id) on delete cascade,
  open boolean not null,
  asked_by text not null,
  action_id text not null,
  asked_at timestamptz not null,
  checked text[] not null,
  counted text[] not null
);
-- One row for each place whose steward has to agree. Its random ID is the address of that question.
create table restore_confirmations (
  id uuid primary key default gen_random_uuid(),
  version_id text not null references restore_requests (version_id) on delete cascade,
  scope_id text not null,
  confirmed_by text,
  confirmed_at timestamptz,
  unique (version_id, scope_id),
  check ((confirmed_by is null) = (confirmed_at is null))
);
revoke all on restore_requests, restore_confirmations from public;
alter table restore_requests enable row level security;
alter table restore_requests force row level security;
alter table restore_confirmations enable row level security;
alter table restore_confirmations force row level security;

-- A hidden version is in no read of a tool or a page. Only the pages for hidden versions see one, by naming it in a setting of its own after their check.
create policy item_versions_app_withheld_select on item_versions for select to witan_app using (
  status = 'withheld' and id = any (string_to_array(current_setting('witan.withheld_ids', true), ','))
);

-- What that check is about: a hidden version in a scope that the caller stewards.
create function witan_withheld_ref(vid text) returns table (id text, scope_id text, status text, writer_handle text) language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select v.id, v.scope_id, v.status, v.writer_handle from public.item_versions v where v.id = vid and public.witan_stewards_shared(vid, array['withheld'])
$$;
revoke all on function witan_withheld_ref(text) from public;
grant execute on function witan_withheld_ref(text) to witan_app;

-- The active members of a group or org scope, and the stewards among them. Nobody for a private scope or one that does not exist.
create function witan_place_members(sid text) returns setof uuid language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select u.person_id from public.users u join public.scopes s on s.id = sid
   where u.status = 'active'
     and (s.kind = 'org' or (s.kind = 'group' and exists (
           select 1 from public.scope_groups sg join public.group_members gm on gm.group_id = sg.group_id where sg.scope_id = sid and gm.person_id = u.person_id)))
$$;
revoke all on function witan_place_members(text) from public;
create function witan_place_stewards(sid text) returns table (person_id uuid, handle text) language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select p.id, p.person_handle from public.witan_place_members(sid) m(i) join public.persons p on p.id = m.i
   where exists (select 1 from public.scope_stewards st where st.scope_id = sid and st.person_id = p.id)
      or exists (select 1 from public.scopes s join public.users u on u.person_id = p.id and u.is_admin where s.id = sid and s.kind = 'org')
$$;
revoke all on function witan_place_stewards(text) from public;

-- Who may agree for `place`: a steward of it who is a member of every counted place (REQ-SEC-037, 053). A counted place without a row has no member, so then nobody may.
create function witan_restore_qualifying(place text, counted text[]) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select q.handle from public.witan_place_stewards(place) q
   where not exists (select 1 from unnest(counted) c(s) where not exists (select 1 from public.witan_place_members(c.s) m(i) where m.i = q.person_id))
   order by 1
$$;
revoke all on function witan_restore_qualifying(text, text[]) from public;
grant execute on function witan_restore_qualifying(text, text[]) to witan_app;

-- Who may answer for `place` in the open request for this version. The request lives as long as who asked is a steward and member of the version's scope.
create function witan_restore_may_answer(vid text, place text) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select h from public.restore_requests r
    join public.item_versions v on v.id = r.version_id and v.status = 'withheld'
    join public.restore_confirmations c on c.version_id = r.version_id and c.scope_id = place and c.confirmed_by is null
    cross join lateral public.witan_restore_qualifying(place, r.counted) h
   where r.version_id = vid and r.open and exists (select 1 from public.witan_place_stewards(v.scope_id) q where q.handle = r.asked_by)
$$;
revoke all on function witan_restore_may_answer(text, text) from public;
grant execute on function witan_restore_may_answer(text, text) to witan_app;

-- How a hidden version comes back (REQ-SEC-053), by its number in its note and place: as an `older` version when a later one is published there, else as the `current` one,
-- which `replaces` an earlier one that is published.
create function witan_restore_plan(vid text) returns table (outcome text, replaces text) language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select case when p.id is null then 'current' when p.version_number > h.version_number then 'older' else 'replaces' end,
         case when p.version_number > h.version_number then null else p.id end
    from public.item_versions h
    left join public.item_versions p on p.item_id = h.item_id and p.scope_id = h.scope_id and p.status = 'published' and p.id <> h.id
   where h.id = vid and h.status = 'withheld'
$$;
revoke all on function witan_restore_plan(text) from public;
-- What its steward is told of that.
create function witan_restore_outcome(vid text) returns text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select r.outcome from public.witan_restore_plan(vid) r where public.witan_stewards_shared(vid, array['withheld'])
$$;
revoke all on function witan_restore_outcome(text) from public;
grant execute on function witan_restore_outcome(text) to witan_app;

-- Holds what decides about a restore, after the hidden version itself: the counter of its note, so that no other version of the note is published or comes back meanwhile, and
-- in ascending ID the version that is published and every source that the version names, those of its chain too. Not the writer's own private ones, which nobody is asked for.
create function witan_restore_hold(vid text) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  h record;
  x record;
begin
  select v.item_id, v.scope_id, v.writer_handle into h from public.item_versions v where v.id = vid;
  perform 1 from public.item_numbers n where n.item_id = h.item_id and n.scope_id = h.scope_id for update;
  for x in
    select i.id, bool_or(i.current) as current from (
      select v.id, true as current from public.item_versions v where v.item_id = h.item_id and v.scope_id = h.scope_id and v.status = 'published'
      union all
      select v.id, false from public.version_sources s join public.item_versions v on v.id = s.source_version_id
       where s.version_id = vid and not (v.scope_kind = 'private' and v.writer_handle = h.writer_handle)
    ) i group by i.id order by i.id
  loop
    if x.current then
      perform 1 from public.item_versions v where v.id = x.id for update;
    else
      perform 1 from public.item_versions v where v.id = x.id for share;
    end if;
  end loop;
end
$$;
revoke all on function witan_restore_hold(text) from public;

-- Locks a hidden version for a steward of its scope. No row when the caller may not, for whatever reason.
create function witan_restore_lock(vid text) returns table (id text, org_id text, scope_id text, scope_kind text, status text, writer_handle text, target_scope_id text, dek_id text)
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform 1 from public.item_versions v where v.id = vid and v.scope_kind <> 'private' for update;
  if not public.witan_stewards_shared(vid, array['withheld']) then
    return;
  end if;
  perform public.witan_restore_hold(vid);
  return query select v.id, v.org_id, v.scope_id, v.scope_kind, v.status, v.writer_handle, v.target_scope_id, v.dek_id from public.item_versions v where v.id = vid;
end
$$;
revoke all on function witan_restore_lock(text) from public;
grant execute on function witan_restore_lock(text) to witan_app;

-- Brings it back, with its row of the search index when people can find it again, and gives the state it has now. The caller holds the locks above and has found that nobody
-- else has to agree. Later checks of the notes that are built on it go by the number of its event (REQ-SEC-059), so the event is there whatever the version becomes.
create function witan_restore_apply(vid text, at timestamptz, words tsvector, vec text) returns text language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  actor text := current_setting('witan.person', true);
  via text := 'admin';
  plan record;
begin
  if coalesce(actor, '') = '' or not public.witan_stewards_shared(vid, array['withheld']) then
    raise exception 'restore: the caller may not bring this version back' using errcode = '42501';
  end if;
  select * into plan from public.witan_restore_plan(vid);
  if plan.replaces is not null then
    update public.item_versions v set status = 'superseded', superseded_at = at where v.id = plan.replaces;
    delete from search.entries where version_id = plan.replaces;
    insert into public.version_events (version_id, event, actor_handle, at, channel) values (plan.replaces, 'supersede', actor, at, via);
  end if;
  if plan.outcome = 'older' then
    update public.item_versions v set status = 'superseded', superseded_at = coalesce(v.superseded_at, at) where v.id = vid;
  else
    update public.item_versions v set status = 'published', superseded_at = null where v.id = vid;
    insert into search.entries (version_id, tsv, embedding) values (vid, words, vec::public.vector);
  end if;
  insert into public.version_events (version_id, event, actor_handle, at, channel) values (vid, 'restore', actor, at, via);
  return case when plan.outcome = 'older' then 'superseded' else 'published' end;
end
$$;
revoke all on function witan_restore_apply(text, timestamptz, tsvector, text) from public;
grant execute on function witan_restore_apply(text, timestamptz, tsvector, text) to witan_app;

-- Down Migration
drop function witan_restore_apply(text, timestamptz, tsvector, text);
drop function witan_restore_lock(text);
drop function witan_restore_hold(text);
drop function witan_restore_outcome(text);
drop function witan_restore_plan(text);
drop function witan_restore_may_answer(text, text);
drop function witan_restore_qualifying(text, text[]);
drop function witan_place_stewards(text);
drop function witan_place_members(text);
drop function witan_withheld_ref(text);
drop policy item_versions_app_withheld_select on item_versions;
drop table restore_confirmations;
drop table restore_requests;
drop function witan_source_facts(text[], text[]);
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
