-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Bringing back a hidden version (REQ-SEC-053, 059, 082): who may see it, who has to agree, and the request that waits for them.

-- As in migration 0091, and whether the server has a row of the source at all. Without one it does not know where the source was (REQ-SEC-053). `gone_at` is when it was hidden
-- or deleted, the first time since it was let through last: deleting a hidden one is not another time. Null when it was not, or when no event says so.
drop function witan_source_facts(text[], text[]);
create function witan_source_facts(ids text[], scopes text[]) returns table (id text, known boolean, passes boolean, gone_from text, gone_at bigint, let_through bigint, written bigint)
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select q.i, bool_or(v.id is not null), coalesce(bool_and(v.scope_id = q.s and v.status in ('published', 'superseded') and v.scope_kind <> 'private'), false),
         max(v.scope_id) filter (where v.status in ('withheld', 'erased') and v.scope_kind <> 'private'),
         (select min(e.id) from public.version_events e where e.version_id = q.i and e.event in ('withhold', 'delete')
            and e.id > coalesce((select max(l.id) from public.version_events l where l.version_id = q.i and l.event in ('approve', 'restore')), 0)),
         (select max(e.id) from public.version_events e where e.version_id = q.i and e.event in ('approve', 'restore')),
         (select max(e.id) from public.version_events e where e.version_id = q.i and e.event = 'write')
    from unnest(ids, scopes) as q(i, s) left join public.item_versions v on v.id = q.i group by q.i
$$;
revoke all on function witan_source_facts(text[], text[]) from public;
grant execute on function witan_source_facts(text[], text[]) to witan_app;

-- The request to bring back a hidden version: one row for a version, whether it is open or not. `checked` holds the sources that somebody had to look at, each as its version
-- and a place, and every recorded source that is gone, looked at or not, with the time; `counted` the places that who agrees must be a member of. IDs only.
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

-- Locks a hidden version, and then its request, for a steward of its scope. No row when the caller may not, for whatever reason.
create function witan_restore_lock(vid text) returns table (id text, org_id text, scope_id text, scope_kind text, status text, writer_handle text, target_scope_id text, dek_id text)
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform 1 from public.item_versions v where v.id = vid and v.scope_kind <> 'private' for update;
  if not public.witan_stewards_shared(vid, array['withheld']) then
    return;
  end if;
  perform public.witan_restore_hold(vid);
  perform 1 from public.restore_requests r where r.version_id = vid for update;
  return query select v.id, v.org_id, v.scope_id, v.scope_kind, v.status, v.writer_handle, v.target_scope_id, v.dek_id from public.item_versions v where v.id = vid;
end
$$;
revoke all on function witan_restore_lock(text) from public;
grant execute on function witan_restore_lock(text) to witan_app;

-- Brings it back, with its row of the search index when people can find it again, and gives the state it has now. The caller holds the locks above and has found that nobody
-- else has to agree. `answering`: the last answer of a request brings it back, so the server does it, and no history names who answered (REQ-SEC-053). Later checks of the notes that are built on it go by the number of its event (REQ-SEC-059), so the event is there whatever the version becomes.
create function witan_restore_apply(vid text, answering boolean, at timestamptz, words tsvector, vec text) returns text language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  person text := current_setting('witan.person', true);
  actor text := case when answering then null else person end;
  via text := case when answering then 'system' else 'admin' end;
  plan record;
begin
  if coalesce(person, '') = '' or exists (select 1 from public.restore_confirmations c where c.version_id = vid and c.confirmed_by is null)
     or (answering and not exists (select 1 from public.restore_requests r join public.restore_confirmations c on c.version_id = r.version_id where r.version_id = vid and r.open and c.confirmed_by = person))
     or (not answering and not public.witan_stewards_shared(vid, array['withheld'])) then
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
revoke all on function witan_restore_apply(text, boolean, timestamptz, tsvector, text) from public;
grant execute on function witan_restore_apply(text, boolean, timestamptz, tsvector, text) to witan_app;

-- Sets an open request to what has to be agreed to now. What was agreed ends when somebody has to look at a source that the request did not have, when any recorded source is gone
-- since, and when it was closed; a source that came back ends nothing. A place that is still asked keeps its row, and so its address.
create function witan_restore_sync(vid text, now_checked text[], now_counted text[], asks text[]) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  update public.restore_confirmations c set confirmed_by = null, confirmed_at = null
   where c.version_id = vid and not exists (select 1 from public.restore_requests r where r.version_id = vid and r.open and now_checked <@ r.checked);
  update public.restore_requests r set open = true, checked = now_checked, counted = now_counted where r.version_id = vid;
  delete from public.restore_confirmations c where c.version_id = vid and c.scope_id <> all (asks);
  insert into public.restore_confirmations (version_id, scope_id) select vid, a from unnest(asks) a on conflict (version_id, scope_id) do nothing;
end
$$;
revoke all on function witan_restore_sync(text, text[], text[], text[]) from public;

-- The caller asks for a hidden version back. Whoever asks last is the one who asks. True when every place that is asked has agreed.
create function witan_restore_ask(vid text, action text, at timestamptz, now_checked text[], now_counted text[], asks text[]) returns boolean
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  person text := current_setting('witan.person', true);
begin
  if coalesce(person, '') = '' or not public.witan_stewards_shared(vid, array['withheld']) then
    raise exception 'restore: the caller may not ask for this version' using errcode = '42501';
  end if;
  insert into public.restore_requests values (vid, true, person, action, at, now_checked, now_counted) on conflict (version_id) do nothing;
  perform public.witan_restore_sync(vid, now_checked, now_counted, asks);
  update public.restore_requests r set asked_by = person, action_id = action, asked_at = at where r.version_id = vid;
  return not exists (select 1 from public.restore_confirmations c where c.version_id = vid and c.confirmed_by is null);
end
$$;
revoke all on function witan_restore_ask(text, text, timestamptz, text[], text[], text[]) from public;
grant execute on function witan_restore_ask(text, text, timestamptz, text[], text[], text[]) to witan_app;

-- The question with this address, for a caller who may answer it now.
create function witan_restore_question(question uuid) returns table (id text, scope_id text, status text, writer_handle text, place text)
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select v.id, v.scope_id, v.status, v.writer_handle, c.scope_id from public.restore_confirmations c join public.item_versions v on v.id = c.version_id
   where c.id = question and current_setting('witan.person', true) in (select h from public.witan_restore_may_answer(c.version_id, c.scope_id) h)
$$;
revoke all on function witan_restore_question(uuid) from public;
grant execute on function witan_restore_question(uuid) to witan_app;

-- Locks what the answer is about, in the order of `witan_restore_lock`, and only then looks whether the caller may answer. No row when not.
create function witan_restore_answer_lock(question uuid) returns table (id text, org_id text, scope_id text, scope_kind text, status text, writer_handle text, target_scope_id text, dek_id text)
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  vid text := (select c.version_id from public.restore_confirmations c where c.id = question);
begin
  perform 1 from public.item_versions v where v.id = vid for update;
  perform public.witan_restore_hold(vid);
  perform 1 from public.restore_requests r where r.version_id = vid for update;
  return query select v.id, v.org_id, v.scope_id, v.scope_kind, v.status, v.writer_handle, v.target_scope_id, v.dek_id
    from public.witan_restore_question(question) q join public.item_versions v on v.id = q.id;
end
$$;
revoke all on function witan_restore_answer_lock(uuid) from public;
grant execute on function witan_restore_answer_lock(uuid) to witan_app;

-- Records that the caller agrees, to the set that has to be looked at now. Gives the action of the newest request, and whether every place has agreed.
create function witan_restore_agree(question uuid, at timestamptz, now_checked text[], now_counted text[], asks text[]) returns table (action_id text, complete boolean)
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  q record;
begin
  select * into q from public.witan_restore_question(question);
  if q.id is null or q.place <> all (asks) then
    raise exception 'restore: the caller may not answer this' using errcode = '42501';
  end if;
  perform public.witan_restore_sync(q.id, now_checked, now_counted, asks);
  update public.restore_confirmations c set confirmed_by = current_setting('witan.person', true), confirmed_at = at where c.id = question;
  return query select r.action_id, not exists (select 1 from public.restore_confirmations c where c.version_id = r.version_id and c.confirmed_by is null)
    from public.restore_requests r where r.version_id = q.id;
end
$$;
revoke all on function witan_restore_agree(uuid, timestamptz, text[], text[], text[]) from public;
grant execute on function witan_restore_agree(uuid, timestamptz, text[], text[], text[]) to witan_app;

-- The caller refuses: the request ends with everything that was agreed. Its row stays, closed, for the day on which it was asked.
create function witan_restore_refuse(question uuid) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  vid text := (select q.id from public.witan_restore_question(question) q);
begin
  if vid is null then
    raise exception 'restore: the caller may not answer this' using errcode = '42501';
  end if;
  update public.restore_requests r set open = false where r.version_id = vid;
  delete from public.restore_confirmations c where c.version_id = vid;
end
$$;
revoke all on function witan_restore_refuse(uuid) from public;
grant execute on function witan_restore_refuse(uuid) to witan_app;

-- The pages (REQ-SEC-082). When a version was hidden, as its history has it.
create function witan_hidden_at(vid text) returns timestamptz language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select e.at from public.version_events e where e.version_id = vid and e.event = 'withhold' order by e.id desc limit 1
$$;
revoke all on function witan_hidden_at(text) from public;

-- The next hidden versions of the places that the caller stewards and is a member of, the one that was written first at the top: after the one named, or before it when `back`.
create function witan_withheld_list(back boolean, from_at timestamptz, from_id text, n int)
  returns table (id text, scope_id text, status text, writer_handle text, created_at timestamptz, t text, hidden_at timestamptz)
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select v.id, v.scope_id, v.status, v.writer_handle, v.created_at, to_char(v.created_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'), public.witan_hidden_at(v.id)
    from public.item_versions v
   where v.status = 'withheld' and v.scope_kind <> 'private'
     and v.scope_id in (select s.id from unnest(string_to_array(current_setting('witan.steward_scopes', true), ',')) s(id)
                         where exists (select 1 from public.witan_place_stewards(s.id) q where q.handle = current_setting('witan.person', true)))
     and (from_id is null or case when back then (v.created_at, v.id) < (from_at, from_id) else (v.created_at, v.id) > (from_at, from_id) end)
   order by case when back then v.created_at end desc, case when back then v.id end desc, v.created_at, v.id limit n
$$;
revoke all on function witan_withheld_list(boolean, timestamptz, text, int) from public;
grant execute on function witan_withheld_list(boolean, timestamptz, text, int) to witan_app;

-- The days on the page of one hidden version: when it was hidden, and when somebody last asked for it, whatever became of that.
create function witan_withheld_days(vid text) returns table (hidden_at timestamptz, asked_at timestamptz) language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select public.witan_hidden_at(vid), (select r.asked_at from public.restore_requests r where r.version_id = vid) where public.witan_stewards_shared(vid, array['withheld'])
$$;
revoke all on function witan_withheld_days(text) from public;
grant execute on function witan_withheld_days(text) to witan_app;

-- Whether this version was hidden once and is not any more, for a steward and member of its scope: back, or deleted.
create function witan_no_longer_withheld(vid text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select public.witan_stewards_shared(vid, array['published', 'superseded', 'erased']) and public.witan_hidden_at(vid) is not null
     and exists (select 1 from public.item_versions v cross join lateral public.witan_place_stewards(v.scope_id) q where v.id = vid and q.handle = current_setting('witan.person', true))
$$;
revoke all on function witan_no_longer_withheld(text) from public;
grant execute on function witan_no_longer_withheld(text) to witan_app;

-- The questions that the caller may answer as the request has it; the server then looks at each as it is now (`offeredRestores`). The
-- place of a source that they answer for, and the place that the version would come back to, and when somebody last asked. Nothing of the version.
create function witan_restore_offered() returns table (id uuid, source_place text, place text, asked_at timestamptz) language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select c.id, c.scope_id, v.scope_id, r.asked_at from public.restore_requests r
    join public.restore_confirmations c on c.version_id = r.version_id and c.confirmed_by is null and c.scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
    join public.item_versions v on v.id = r.version_id
   where r.open and current_setting('witan.person', true) in (select h from public.witan_restore_may_answer(r.version_id, c.scope_id) h)
   order by c.id
$$;
revoke all on function witan_restore_offered() from public;
grant execute on function witan_restore_offered() to witan_app;

-- A request is for a version that is hidden: whatever changes that ends it.
create function restore_requests_end() returns trigger language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  delete from public.restore_requests where version_id = new.id;
  return null;
end
$$;
revoke all on function restore_requests_end() from public;
create trigger item_versions_end_restore_requests after update of status on item_versions for each row when (old.status = 'withheld' and new.status <> 'withheld') execute function restore_requests_end();

-- It also ends when who asked is no longer an active steward and member of the version's scope, and does not come back with the role (REQ-SEC-053). The lock makes an answer
-- that is given at the same moment wait, and then find it closed.
-- One case stays: a press that commits just after the role was lost leaves an open request. Nobody can answer it until the role is back, and then the stewards of the sources
-- still have to agree. To close it, this would have to take the directory's locks before those of the version, against the lock order.
create function restore_requests_lost() returns trigger language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  lost text[];
begin
  select array_agg(x.version_id) into lost from (
    select r.version_id from public.restore_requests r join public.item_versions v on v.id = r.version_id
     where r.open and not exists (select 1 from public.witan_place_stewards(v.scope_id) q where q.handle = r.asked_by)
     order by r.version_id for update of r
  ) x;
  update public.restore_requests r set open = false where r.version_id = any (lost);
  delete from public.restore_confirmations c where c.version_id = any (lost);
  return null;
end
$$;
revoke all on function restore_requests_lost() from public;
create trigger scope_stewards_end_restore_requests after delete on scope_stewards for each statement execute function restore_requests_lost();
create trigger scope_groups_end_restore_requests after delete on scope_groups for each statement execute function restore_requests_lost();
create trigger group_members_end_restore_requests after delete on group_members for each statement execute function restore_requests_lost();
create trigger users_end_restore_requests after delete or update of status, is_admin on users for each statement execute function restore_requests_lost();

-- Deleting a hidden version for good. What a delete of `root` changes, as `witan_built_on` has it. With `keep_later`, and when the last of the events of `root` that hid it or
-- let it through hid it, it leaves out what was restored or proposed after that (REQ-SEC-038): whoever did so has looked at it since. A number that is missing keeps nothing. It
-- is an argument because a delete that a restore of a backup repeats must hide them all (REQ-CRYPT-062).
create function witan_withhold_set(root text, keep_later boolean) returns table (id text, waiting boolean) language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  with last as (select e.id as n, e.event from public.version_events e where e.version_id = root and e.event in ('approve', 'restore', 'withhold') order by e.id desc limit 1)
  select b.id, b.waiting from public.witan_built_on(root, false) b
   where not (keep_later and exists (
     select 1 from last l join public.version_events e on e.version_id = b.id and e.event in ('restore', 'propose') and e.id > l.n where l.event = 'withhold'))
$$;
revoke all on function witan_withhold_set(text, boolean) from public;

-- These two as in migration 0092, with that set. Both calls of one delete must say the same.
drop function witan_withhold_plan(text);
create function witan_withhold_plan(root text, keep_later boolean default false) returns table (id text, org_id text, scope_id text, scope_kind text, status text, writer_handle text, target_scope_id text, dek_id text, waiting boolean)
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  seen text[] := '{}';
  found_now text[];
begin
  perform public.witan_shared_erased_here(root);
  loop
    select coalesce(array_agg(c.id order by c.id), '{}') into found_now from public.witan_withhold_set(root, keep_later) c;
    exit when found_now = seen;
    perform 1 from public.item_versions v where v.id = any (found_now) order by v.id for update;
    seen := found_now;
  end loop;
  return query
    select v.id, v.org_id, v.scope_id, v.scope_kind, v.status, v.writer_handle, v.target_scope_id, v.dek_id, v.status = 'pending' from public.item_versions v where v.id = any (seen) order by v.id;
end
$$;
revoke all on function witan_withhold_plan(text, boolean) from public;
grant execute on function witan_withhold_plan(text, boolean) to witan_app;
drop function witan_withhold_apply(text, text[], text[], timestamptz);
create function witan_withhold_apply(root text, hide text[], send_back text[], at timestamptz, keep_later boolean default false) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform public.witan_shared_erased_here(root);
  if exists (
    select 1 from public.witan_withhold_set(root, keep_later) c
      full join (select h, false as w from unnest(hide) h union all select b, true from unnest(send_back) b) g on g.h = c.id and g.w = c.waiting
     where g.h is null or c.id is null
  ) then
    raise exception 'withhold: the set is not what was built on the root' using errcode = '42501';
  end if;
  delete from search.entries where version_id = any (hide);
  update public.item_versions set status = 'withheld' where id = any (hide);
  insert into public.version_events (version_id, event, at, channel) select h, 'withhold', at, 'system' from unnest(hide) h order by h;
  update public.item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = any (send_back);
  update public.proposals set state = 'rejected', decided_at = at, decided_by = null where version_id = any (send_back) and state = 'open';
  update public.declassifications set state = 'void', confirmed_by = null, confirmed_at = null where proposal_version_id = any (send_back) and state <> 'void';
end
$$;
revoke all on function witan_withhold_apply(text, text[], text[], timestamptz, boolean) from public;
grant execute on function witan_withhold_apply(text, text[], text[], timestamptz, boolean) to witan_app;

-- Locks a hidden version that the caller may delete for good, a steward and member of its scope: the version, then its erase lock, in the order of migration 0092.
create function witan_withheld_erase_lock(vid text) returns table (id text, org_id text, scope_id text, scope_kind text, status text, writer_handle text, target_scope_id text, dek_id text)
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform 1 from public.item_versions v where v.id = vid and v.scope_kind <> 'private' for update;
  if not public.witan_stewards_shared(vid, array['withheld'])
     or not exists (select 1 from public.item_versions v cross join lateral public.witan_place_stewards(v.scope_id) q where v.id = vid and q.handle = current_setting('witan.person', true)) then
    return;
  end if;
  perform pg_advisory_xact_lock(hashtextextended('witan.erase.' || vid, 0));
  return query select v.id, v.org_id, v.scope_id, v.scope_kind, v.status, v.writer_handle, v.target_scope_id, v.dek_id from public.item_versions v where v.id = vid;
end
$$;
revoke all on function witan_withheld_erase_lock(text) from public;
grant execute on function witan_withheld_erase_lock(text) to witan_app;

-- The erase of that version. A request for it ends with its state. False when the caller may not, and then nothing changed.
create function witan_erase_withheld(vid text, at timestamptz, action text, via text) returns boolean language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  if not exists (select 1 from public.witan_withheld_erase_lock(vid)) then
    return false;
  end if;
  perform public.witan_erase_rows(array[vid], at, action, current_setting('witan.person', true), null, via);
  return true;
end
$$;
revoke all on function witan_erase_withheld(text, timestamptz, text, text) from public;
grant execute on function witan_erase_withheld(text, timestamptz, text, text) to witan_app;

-- Down Migration
drop function witan_erase_withheld(text, timestamptz, text, text);
drop function witan_withheld_erase_lock(text);
drop function witan_withhold_apply(text, text[], text[], timestamptz, boolean);
create function witan_withhold_apply(root text, hide text[], send_back text[], at timestamptz) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform public.witan_shared_erased_here(root);
  if exists (
    select 1 from public.witan_built_on(root, false) c
      full join (select h, false as w from unnest(hide) h union all select b, true from unnest(send_back) b) g on g.h = c.id and g.w = c.waiting
     where g.h is null or c.id is null
  ) then
    raise exception 'withhold: the set is not what was built on the root' using errcode = '42501';
  end if;
  delete from search.entries where version_id = any (hide);
  update public.item_versions set status = 'withheld' where id = any (hide);
  insert into public.version_events (version_id, event, at, channel) select h, 'withhold', at, 'system' from unnest(hide) h order by h;
  update public.item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = any (send_back);
  update public.proposals set state = 'rejected', decided_at = at, decided_by = null where version_id = any (send_back) and state = 'open';
  update public.declassifications set state = 'void', confirmed_by = null, confirmed_at = null where proposal_version_id = any (send_back) and state <> 'void';
end
$$;
revoke all on function witan_withhold_apply(text, text[], text[], timestamptz) from public;
grant execute on function witan_withhold_apply(text, text[], text[], timestamptz) to witan_app;
drop function witan_withhold_plan(text, boolean);
create function witan_withhold_plan(root text) returns table (id text, org_id text, scope_id text, scope_kind text, status text, writer_handle text, target_scope_id text, dek_id text, waiting boolean)
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  seen text[] := '{}';
  found_now text[];
begin
  perform public.witan_shared_erased_here(root);
  loop
    select coalesce(array_agg(c.id order by c.id), '{}') into found_now from public.witan_built_on(root, false) c;
    exit when found_now = seen;
    perform 1 from public.item_versions v where v.id = any (found_now) order by v.id for update;
    seen := found_now;
  end loop;
  return query
    select v.id, v.org_id, v.scope_id, v.scope_kind, v.status, v.writer_handle, v.target_scope_id, v.dek_id, v.status = 'pending' from public.item_versions v where v.id = any (seen) order by v.id;
end
$$;
revoke all on function witan_withhold_plan(text) from public;
grant execute on function witan_withhold_plan(text) to witan_app;
drop function witan_withhold_set(text, boolean);
drop trigger users_end_restore_requests on users;
drop trigger group_members_end_restore_requests on group_members;
drop trigger scope_groups_end_restore_requests on scope_groups;
drop trigger scope_stewards_end_restore_requests on scope_stewards;
drop function restore_requests_lost();
drop trigger item_versions_end_restore_requests on item_versions;
drop function restore_requests_end();
drop function witan_restore_offered();
drop function witan_no_longer_withheld(text);
drop function witan_withheld_days(text);
drop function witan_withheld_list(boolean, timestamptz, text, int);
drop function witan_hidden_at(text);
drop function witan_restore_refuse(uuid);
drop function witan_restore_agree(uuid, timestamptz, text[], text[], text[]);
drop function witan_restore_answer_lock(uuid);
drop function witan_restore_question(uuid);
drop function witan_restore_ask(text, text, timestamptz, text[], text[], text[]);
drop function witan_restore_sync(text, text[], text[], text[]);
drop function witan_restore_apply(text, boolean, timestamptz, tsvector, text);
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
