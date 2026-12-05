-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 11: a steward of a recorded scope confirms the declassification of one requirement (REQ-SEC-037, REQ-SEC-030). What the app role may do here, and
-- no more: read the requirements that are offered to the person of the connection, and move one of them from `required` to `confirmed` as that person. The
-- qualification is one definition (`witan_declass_qualifying`, migration 0043) read live by every function below; the person is always the connection's own
-- (`witan.person`), never an argument, so a function cannot be asked about someone else. Every policy states its whole condition in its WITH CHECK as well
-- as its USING (permissive policies are OR'd per clause, not matched in pairs).

-- May the person of this connection confirm the requirement for `recorded` of proposal `vid` now? The proposal is open and pending with its requirements
-- computed, no version of its source snapshot is a pending version of another writer (REQ-SEC-052), the requirement exists and is not void, and the person
-- is among the qualifying stewards. It does not look at the state of this one requirement, so the same answer holds for the row before and after the
-- confirm (the WITH CHECK reads it for the new row).
create function witan_declass_may_confirm(vid text, recorded text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce(current_setting('witan.person', true), '') <> '' and exists (
    select 1
      from public.proposals p
      join public.item_versions v on v.id = p.version_id and v.status = 'pending'
     where p.version_id = vid and p.state = 'open' and p.requirements_computed_at is not null
       and exists (select 1 from public.declassifications d where d.proposal_version_id = vid and d.recorded_scope_id = recorded and d.state <> 'void')
       and not exists (
             select 1 from public.version_sources s join public.item_versions x on x.id = s.source_version_id
              where s.version_id = v.id and x.status = 'pending' and x.writer_handle <> v.writer_handle
           )
       and exists (select 1 from public.witan_declass_qualifying(vid, recorded) as q(h) where q.h = current_setting('witan.person', true))
  )
$$;
revoke all on function witan_declass_may_confirm(text, text) from public;
grant execute on function witan_declass_may_confirm(text, text) to witan_app;

-- The requirements offered to the person of this connection (`person` must be that person: any other value gives nothing): still required, with the
-- proposal's reference and its target scope. IDs only; nothing here names a title, a content or a source.
create function witan_declass_offered(person text) returns table (id uuid, version_id text, recorded_scope_id text, target_scope_id text, proposal_ref uuid)
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select d.id, d.proposal_version_id, d.recorded_scope_id, v.target_scope_id, p.ref
    from public.declassifications d
    join public.proposals p on p.version_id = d.proposal_version_id and p.state = 'open'
    join public.item_versions v on v.id = d.proposal_version_id and v.status = 'pending'
   where person = current_setting('witan.person', true) and d.state = 'required'
     and public.witan_declass_open(v.id, d.recorded_scope_id)
     and exists (select 1 from public.witan_declass_qualifying(v.id, d.recorded_scope_id) as q(h) where q.h = person)
   order by d.created_at, d.id
$$;
revoke all on function witan_declass_offered(text) from public;
grant execute on function witan_declass_offered(text) to witan_app;

-- Locks the version row of the requirement `rid` (the lock of the transition code: the same order, item version first), only when the person of the
-- connection may confirm it, and answers again after the lock, because the state may have changed while the lock was awaited. It is the way a source steward
-- takes the lock: the steward cannot read or update the version row itself.
create function witan_declass_lock(rid uuid) returns table (version_id text, recorded_scope_id text, proposal_ref uuid) language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  vid text;
  rec text;
begin
  select d.proposal_version_id, d.recorded_scope_id into vid, rec from public.declassifications d where d.id = rid and d.state = 'required';
  if vid is null or not public.witan_declass_may_confirm(vid, rec) then
    return;
  end if;
  perform 1 from public.item_versions v where v.id = vid for update;
  select d.proposal_version_id, d.recorded_scope_id into vid, rec from public.declassifications d where d.id = rid and d.state = 'required';
  if vid is null or not public.witan_declass_may_confirm(vid, rec) then
    return;
  end if;
  return query select d.proposal_version_id, d.recorded_scope_id, p.ref from public.declassifications d join public.proposals p on p.version_id = d.proposal_version_id where d.id = rid;
end
$$;
revoke all on function witan_declass_lock(uuid) from public;
grant execute on function witan_declass_lock(uuid) to witan_app;

-- A qualifying steward reads the requirement rows offered to them (and only those: the writer keeps the policy of 0043).
create policy declassifications_app_steward_select on declassifications for select to witan_app using (witan_declass_may_confirm(proposal_version_id, recorded_scope_id));
-- The confirm: `required` to `confirmed`, by the person of the connection, with a time. The column grant (0042) lets the app role change state and the
-- confirmation columns only; the proposal and the recorded scope can never change.
create policy declassifications_app_confirm on declassifications for update to witan_app
  using (state = 'required' and witan_declass_may_confirm(proposal_version_id, recorded_scope_id))
  with check (
    state = 'confirmed' and confirmed_by = current_setting('witan.person', true) and confirmed_at is not null
    and witan_declass_may_confirm(proposal_version_id, recorded_scope_id)
  );

-- Down Migration
drop policy declassifications_app_confirm on declassifications;
drop policy declassifications_app_steward_select on declassifications;
drop function witan_declass_lock(uuid);
drop function witan_declass_offered(text);
drop function witan_declass_may_confirm(text, text);
