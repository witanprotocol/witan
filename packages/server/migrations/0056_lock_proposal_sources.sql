-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 final review S5 (REQ-SEC-051, REQ-WRT-041): a proposal and a reject of one of its sources serialise. A version that is being proposed takes, for share
-- and in ascending ID, the rows of its sources that another writer wrote, before it computes its requirements. A reject (and its cascade) holds those rows for
-- update until it commits, so a proposal that read a pending source either waits for the reject and then sees the source as it is (a returned source is the
-- re-proposal case the requirements already handle), or commits first and is found by the cascade, whose own look after its locks sees the committed pending
-- version. A definer function because the writer's connection cannot lock a row it cannot update. It answers only for a version of the caller (the person the
-- server set for the transaction) that is private or pending, and only for the sources of that version, so it locks nothing else.
create function witan_lock_proposal_sources(vid text) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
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
revoke all on function witan_lock_proposal_sources(text) from public;
grant execute on function witan_lock_proposal_sources(text) to witan_app;

-- Down Migration
drop function witan_lock_proposal_sources(text);
