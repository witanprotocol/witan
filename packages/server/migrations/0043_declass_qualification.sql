-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 fix round 1, items 2 and 3 (Kai I1, I2, N4; Remy 2): the qualification of a source steward is decided by a function that reads every requirement of
-- the proposal whatever the caller can see, so it can never fail open on a connection that cannot see the proposal; the requirements are visible to the
-- writer alone (REQ-SEC-037: the stewards of the target never learn that a declassification happened); and a requirement is offered only while no source
-- of the proposal is another writer's pending version (REQ-SEC-052, TC-LEAK-084).

-- The people who may confirm the declassification of recorded scope `recorded` for this proposal: a steward of that scope who is also a member of every
-- other recorded scope with a requirement of the same proposal (the content may carry any of them). Admins are the stewards of the org scope, and every
-- active person is a member of it. Void requirements do not count. A steward of the recorded scope qualifies only while a member of it (REQ-PRIN-016: a steward
-- who has left the scope is not one for any purpose; final review S8). It returns handles only.
create function witan_declass_qualifying(vid text, recorded text) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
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
   order by p.person_handle
$$;
revoke all on function witan_declass_qualifying(text, text) from public;
grant execute on function witan_declass_qualifying(text, text) to witan_app;

-- True while a proposal that is pending has an open requirement for this recorded scope, and no version of its source snapshot is, now, a pending version
-- of another writer (the same hold as `witan_proposal_ready`; a chain entry behind a published source holds it too, which can only over-hold).
create or replace function witan_declass_open(vid text, recorded text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce(recorded, '') <> '' and exists (
    select 1
      from public.item_versions v
      join public.proposals p on p.version_id = v.id and p.state = 'open'
      join public.declassifications d on d.proposal_version_id = v.id
     where v.id = vid and v.status = 'pending' and d.recorded_scope_id = recorded and d.state = 'required'
       and not exists (
             select 1 from public.version_sources s join public.item_versions x on x.id = s.source_version_id
              where s.version_id = v.id and x.status = 'pending' and x.writer_handle <> v.writer_handle
           )
  )
$$;

-- The writer sees the requirements of their own proposal and nobody else does through a table policy; a steward reads them only through the functions above.
drop policy declassifications_app_select on declassifications;
create policy declassifications_app_select on declassifications for select to witan_app using (witan_caller_wrote_version(proposal_version_id));
-- A requirement is created `required`, never already confirmed.
drop policy declassifications_app_insert on declassifications;
create policy declassifications_app_insert on declassifications for insert to witan_app
  with check (witan_caller_wrote_version(proposal_version_id) and state = 'required' and confirmed_by is null and confirmed_at is null);

-- Down Migration
drop policy declassifications_app_insert on declassifications;
create policy declassifications_app_insert on declassifications for insert to witan_app with check (witan_caller_wrote_version(declassifications.proposal_version_id));
drop policy declassifications_app_select on declassifications;
create policy declassifications_app_select on declassifications for select to witan_app using (
  exists (select 1 from item_versions v where v.id = declassifications.proposal_version_id)
);
create or replace function witan_declass_open(vid text, recorded text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce(recorded, '') <> '' and exists (
    select 1
      from public.item_versions v
      join public.proposals p on p.version_id = v.id and p.state = 'open'
      join public.declassifications d on d.proposal_version_id = v.id
     where v.id = vid and v.status = 'pending' and d.recorded_scope_id = recorded and d.state = 'required'
  )
$$;
drop function witan_declass_qualifying(text, text);
