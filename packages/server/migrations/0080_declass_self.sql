-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- REQ-WRT-014 (Q-09): a source steward who confirms a declassification of their own proposal is told so on the page and recorded as `self`. The steward
-- cannot read the proposal's version row, so the one fact the page and the audit record need comes from here: whether the person of this connection may
-- confirm the requirement now (one definition, `witan_declass_may_confirm`) and is the writer of the proposal. A boolean only; no handle, title or content
-- leaves the function, and the person is always the connection's own (`witan.person`), never an argument.
create function witan_declass_self(vid text, recorded text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select public.witan_declass_may_confirm(vid, recorded)
     and exists (select 1 from public.item_versions v where v.id = vid and v.writer_handle = current_setting('witan.person', true))
$$;
revoke all on function witan_declass_self(text, text) from public;
grant execute on function witan_declass_self(text, text) to witan_app;


-- The confirm decides `self` under the row lock too (Kai I1): `witan_declass_lock` also answers `own`, computed in the statement that follows the second
-- `may_confirm` check, so a directory change between the update and the audit record cannot drop `self`. The writer of a version never changes (REQ-ITEM-020).
-- The return type changes, so the function is replaced by drop and create; the grants are repeated.
drop function witan_declass_lock(uuid);
create function witan_declass_lock(rid uuid) returns table (version_id text, recorded_scope_id text, proposal_ref uuid, own boolean) language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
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
  return query select d.proposal_version_id, d.recorded_scope_id, p.ref, coalesce((select v.writer_handle = current_setting('witan.person', true) from public.item_versions v where v.id = d.proposal_version_id), false)
    from public.declassifications d join public.proposals p on p.version_id = d.proposal_version_id where d.id = rid;
end
$$;
revoke all on function witan_declass_lock(uuid) from public;
grant execute on function witan_declass_lock(uuid) to witan_app;

-- Down Migration
drop function witan_declass_lock(uuid);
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
drop function witan_declass_self(text, text);
