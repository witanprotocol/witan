-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- A write or proposal with a target and the delete of one of its sources take turns (REQ-SEC-038, REQ-SEC-051), and a correction of a version that is gone is told so.

-- As in migration 0056, for every source but the writer's own private ones: also a shared version that the writer wrote themselves, and also one of the chain, which
-- a delete reaches when the version between them does not pass it on (REQ-SEC-059). The cascade of a delete holds the rows of what it hides or returns until it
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

-- Which of these recorded sources no longer pass a removal on (REQ-SEC-059): a version passes it on only while it is `published` or `superseded` in the place that was
-- recorded for it. It answers only for the pairs that it is given, which come from the caller's own source snapshot.
create function witan_sources_not_passing(ids text[], scopes text[]) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select i from unnest(ids) as t(i)
  except
  select v.id from unnest(ids, scopes) as q(i, s) join public.item_versions v on v.id = q.i and v.scope_id = q.s
   where v.status in ('published', 'superseded') and v.scope_kind <> 'private'
$$;
revoke all on function witan_sources_not_passing(text[], text[]) from public;
grant execute on function witan_sources_not_passing(text[], text[]) to witan_app;

-- Down Migration
drop function witan_sources_not_passing(text[], text[]);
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
