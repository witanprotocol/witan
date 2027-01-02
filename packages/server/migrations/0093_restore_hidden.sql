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

-- Down Migration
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
