-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 15: reject (T4 by a target steward), the rejection of a declassification (REQ-SEC-037) and the system reject (REQ-SEC-051).
-- A returned version is private to its writer, and the steward who returns it cannot read it afterwards. PostgreSQL checks the new row of an UPDATE against the
-- SELECT policies too, so no UPDATE policy of the app role can return a version to a person who does not read the result. Each return is therefore one function
-- of the owner, the only way to make this edge: it checks the caller (the settings the server sets for the transaction, as the policies read them) and does the
-- whole change, so there is no combination of policies to reason about (Kai's rule). The app role has no policy that moves a version to private any more.

-- The edges of the app role: private to pending (propose) and pending to published (approve, by a steward of the target and when the proposal is ready; the
-- trigger repeats the policy's USING, which a combination with another policy would otherwise skip). Never pending to private: that is the functions below.
create or replace function item_versions_app_edges() returns trigger language plpgsql as $$
begin
  if current_user <> 'witan_app' then
    return new;
  end if;
  if new.status is distinct from old.status and not (
       (old.status = 'private' and new.status = 'pending')
    or (old.status = 'pending' and new.status = 'published')
  ) then
    raise exception 'the app role may not move a version from % to %', old.status, new.status using errcode = '42501';
  end if;
  if old.status = 'pending' and new.status = 'pending' then
    raise exception 'the app role may not change a pending version' using errcode = '42501';
  end if;
  if old.status = 'pending' and new.status = 'published' and (
       new.scope_id is distinct from old.target_scope_id or new.scope_kind is distinct from old.target_scope_kind
    or new.writer_handle is distinct from old.writer_handle or new.org_id is distinct from old.org_id or new.dek_id is distinct from old.dek_id
    or old.target_scope_id is null
    or not (old.target_scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ',')))
    or not witan_proposal_ready(old.id, old.target_scope_id)
  ) then
    raise exception 'the app role may publish a version only into the scope it was proposed to, by its steward, when it is ready' using errcode = '42501';
  end if;
  return new;
end
$$;

-- T4 by a steward of the target (REQ-WRT-022, REQ-WRT-040): the pending version returns to its writer's private scope as it was written (only the status and
-- the target change), its open proposal is rejected by the caller, every requirement of it is void, and a `reject` event names the caller. No reason is
-- taken or stored. Returns false when the caller may not (not pending, no open proposal, not a steward of the target now): then nothing changed.
create function witan_reject_version(vid text, at timestamptz) returns boolean language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  person text := current_setting('witan.person', true);
  moved integer;
begin
  if coalesce(person, '') = '' then
    return false;
  end if;
  if not exists (
    select 1 from public.item_versions v join public.proposals p on p.version_id = v.id and p.state = 'open'
     where v.id = vid and v.status = 'pending' and v.target_scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
  ) then
    return false;
  end if;
  update public.item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = vid and status = 'pending';
  get diagnostics moved = row_count;
  if moved <> 1 then
    return false;
  end if;
  update public.proposals set state = 'rejected', decided_at = at, decided_by = person where version_id = vid and state = 'open';
  update public.declassifications set state = 'void', confirmed_by = null, confirmed_at = null where proposal_version_id = vid and state in ('required', 'confirmed');
  insert into public.version_events (version_id, event, actor_handle, at) values (vid, 'reject', person, at);
  return true;
end
$$;
revoke all on function witan_reject_version(text, timestamptz) from public;
grant execute on function witan_reject_version(text, timestamptz) to witan_app;

-- The rejection of a declassification by a qualifying source steward (REQ-SEC-037, the one definition of migration 0043): the requirement is rejected, the
-- version returns to private, the proposal is rejected, every other requirement is void, and NOTHING is written to the version's history (REQ-WRT-040,
-- REQ-AUTHZ-033). Returns the version ID, or null when the caller may not (nothing changed).
create function witan_reject_declassification(rid uuid, at timestamptz) returns text language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  person text := current_setting('witan.person', true);
  vid text;
  recorded text;
  moved integer;
begin
  select d.proposal_version_id, d.recorded_scope_id into vid, recorded from public.declassifications d where d.id = rid and d.state = 'required';
  if vid is null or coalesce(person, '') = '' or not public.witan_declass_may_confirm(vid, recorded) then
    return null;
  end if;
  update public.item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = vid and status = 'pending';
  get diagnostics moved = row_count;
  if moved <> 1 then
    return null;
  end if;
  update public.declassifications set state = 'rejected' where id = rid and state = 'required';
  update public.declassifications set state = 'void', confirmed_by = null, confirmed_at = null where proposal_version_id = vid and id <> rid and state in ('required', 'confirmed');
  -- The proposal's `decided_by` is read by the writer: a source steward's handle stays out of it (REQ-SEC-037, the writer sees only the return to private; S9).
  update public.proposals set state = 'rejected', decided_at = at, decided_by = null where version_id = vid and state = 'open';
  return vid;
end
$$;
revoke all on function witan_reject_declassification(uuid, timestamptz) from public;
grant execute on function witan_reject_declassification(uuid, timestamptz) to witan_app;

-- The source steward reads the sealed metadata of the version they reject, for the wrap, by this function only (they do not read the version row): it answers
-- for a requirement the caller may confirm or reject, and gives the columns the wrap needs, never the body.
create function witan_declass_reject_row(rid uuid) returns table (id text, org_id text, scope_id text, scope_kind text, status text, writer_handle text, target_scope_id text, dek_id text)
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select v.id, v.org_id, v.scope_id, v.scope_kind, v.status, v.writer_handle, v.target_scope_id, v.dek_id
    from public.declassifications d join public.item_versions v on v.id = d.proposal_version_id
   where d.id = rid and d.state = 'required' and public.witan_declass_may_confirm(d.proposal_version_id, d.recorded_scope_id)
$$;
revoke all on function witan_declass_reject_row(uuid) from public;
grant execute on function witan_declass_reject_row(uuid) to witan_app;

-- ---- System reject (REQ-SEC-051) -------------------------------------------------------------------------------------------------------------------
-- A pending version of another writer that has a rejected version in its effective source set goes back to private, whoever wrote it: no app-role policy can
-- reach it (it is not the caller's), so these two functions are the only way, and they answer only for the dependants of a version that left the pending
-- state IN THE CALLER'S OWN TRANSACTION (its row was written by this transaction). One recursive query reaches the whole chain, to a fixpoint (Kai PB1).

create function witan_changed_in_this_transaction(vid text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (
    select 1 from public.item_versions v
     where v.id = vid and v.status = 'private' and v.target_scope_id is null
       and v.xmin::text::bigint = (pg_current_xact_id()::text::bigint % 4294967296)
  )
$$;
revoke all on function witan_changed_in_this_transaction(text) from public;

-- The pending versions of other writers that depend on `root`, directly or through each other (a pending version that is itself rejected counts as leaving).
create function witan_system_reject_closure(root text) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  with recursive dep(id, writer) as (
    select d.id, d.writer_handle
      from public.version_sources s
      join public.item_versions x on x.id = s.source_version_id
      join public.item_versions d on d.id = s.version_id
     where s.source_version_id = root and d.status = 'pending' and d.writer_handle <> x.writer_handle
    union
    select d.id, d.writer_handle
      from dep
      join public.version_sources s on s.source_version_id = dep.id
      join public.item_versions d on d.id = s.version_id
     where d.status = 'pending' and d.writer_handle <> dep.writer
  )
  select distinct id from dep order by id
$$;
revoke all on function witan_system_reject_closure(text) from public;

-- Locks the dependants in ascending version ID, then looks again and locks what the wait let in, until the set does not change. Returns the sealed metadata
-- a wrap needs, never a body.
create function witan_system_reject_plan(root text) returns table (id text, org_id text, scope_id text, scope_kind text, status text, writer_handle text, target_scope_id text, dek_id text)
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  seen text[] := '{}';
  now_set text[];
begin
  -- A caller that got the order wrong, or a later savepoint (which gives the subtransaction its own xid), must fail closed: an empty plan would leave every
  -- dependant pending with a source that is now private, which then counts as ready (final review, Cass N1, Kai N2).
  if not public.witan_changed_in_this_transaction(root) then
    raise exception 'system reject: the root did not change in this transaction' using errcode = '42501';
  end if;
  loop
    select coalesce(array_agg(c order by c), '{}') into now_set from public.witan_system_reject_closure(root) as c;
    exit when now_set = seen;
    perform 1 from public.item_versions v where v.id = any (now_set) order by v.id for update;
    seen := now_set;
  end loop;
  return query
    select v.id, v.org_id, v.scope_id, v.scope_kind, v.status, v.writer_handle, v.target_scope_id, v.dek_id
      from public.item_versions v where v.id = any (seen) and v.status = 'pending' order by v.id;
end
$$;
revoke all on function witan_system_reject_plan(text) from public;
grant execute on function witan_system_reject_plan(text) to witan_app;

-- Moves exactly the dependants of `root` that it is given back to private, closes their proposals and voids every requirement of them. An ID that is not in
-- the closure of `root` makes the call fail, so it cannot be used on any other version. Nothing is written to the history of a version (REQ-WRT-041).
create function witan_system_reject_apply(root text, ids text[], at timestamptz) returns integer language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  moved integer;
begin
  if not public.witan_changed_in_this_transaction(root) then
    raise exception 'system reject: the root did not change in this transaction' using errcode = '42501';
  end if;
  if exists (select 1 from unnest(ids) as t(i) where i not in (select c from public.witan_system_reject_closure(root) as c)) then
    raise exception 'system reject: a version is not a dependant of the root' using errcode = '42501';
  end if;
  -- The whole closure or nothing: a caller cannot leave a dependant pending (final review, Kai N2).
  if exists (select 1 from public.witan_system_reject_closure(root) as c where c <> all (ids)) then
    raise exception 'system reject: the set does not hold every dependant of the root' using errcode = '42501';
  end if;
  update public.item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = any (ids) and status = 'pending';
  get diagnostics moved = row_count;
  update public.proposals set state = 'rejected', decided_at = at, decided_by = null where version_id = any (ids) and state = 'open';
  update public.declassifications set state = 'void', confirmed_by = null, confirmed_at = null where proposal_version_id = any (ids) and state <> 'void';
  return moved;
end
$$;
revoke all on function witan_system_reject_apply(text, text[], timestamptz) from public;
grant execute on function witan_system_reject_apply(text, text[], timestamptz) to witan_app;

-- Down Migration
drop function witan_system_reject_apply(text, text[], timestamptz);
drop function witan_system_reject_plan(text);
drop function witan_system_reject_closure(text);
drop function witan_changed_in_this_transaction(text);
drop function witan_declass_reject_row(uuid);
drop function witan_reject_declassification(uuid, timestamptz);
drop function witan_reject_version(text, timestamptz);
create or replace function item_versions_app_edges() returns trigger language plpgsql as $$
begin
  if current_user = 'witan_app' and new.status is distinct from old.status and not (
       (old.status = 'private' and new.status = 'pending')
    or (old.status = 'pending' and new.status in ('published', 'private'))
  ) then
    raise exception 'the app role may not move a version from % to %', old.status, new.status using errcode = '42501';
  end if;
  if current_user = 'witan_app' and old.status = 'pending' and new.status = 'pending' then
    raise exception 'the app role may not change a pending version' using errcode = '42501';
  end if;
  if current_user = 'witan_app' and old.status = 'pending' and new.status = 'published' and (
       new.scope_id is distinct from old.target_scope_id or new.scope_kind is distinct from old.target_scope_kind
    or new.writer_handle is distinct from old.writer_handle or new.org_id is distinct from old.org_id or new.dek_id is distinct from old.dek_id
  ) then
    raise exception 'the app role may publish a version only into the scope it was proposed to' using errcode = '42501';
  end if;
  return new;
end $$;
