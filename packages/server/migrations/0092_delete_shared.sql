-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Deleting a shared version (T8, REQ-TOOL-902, REQ-SEC-038, 040, 051, REQ-ERA-011): the link that a steward confirms, the erase of the version, and what happens in the
-- same transaction to the versions that were built on it.

-- One confirmation link (REQ-WRT-025 to 028): only the hash of its reference, for one person, one version and a limited time, with the agent that asked for it.
create table delete_links (
  link_hash bytea primary key check (length(link_hash) = 32),
  version_id text not null references item_versions (id) on delete cascade,
  person_handle text not null,
  agent_client_id text not null,
  created_at timestamptz not null,
  expires_at timestamptz not null check (expires_at > created_at)
);
-- No planner statistics of a `bytea` column (migration 0089).
alter table delete_links alter column link_hash set statistics 0;
create index delete_links_version on delete_links (version_id);
create index delete_links_expiry on delete_links (expires_at);
revoke all on delete_links from public;
alter table delete_links enable row level security;
alter table delete_links force row level security;

-- A link is for the version as it was when the link was made: any change of its state ends it, also when the state comes back later.
create function delete_links_end() returns trigger language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  delete from public.delete_links where version_id = new.id;
  return null;
end
$$;
revoke all on function delete_links_end() from public;
create trigger item_versions_end_delete_links after update of status on item_versions for each row when (old.status is distinct from new.status) execute function delete_links_end();

-- Whether the caller stewards the scope of this shared version. The settings are those the server sets for the transaction, as the policies read them.
create function witan_stewards_shared(vid text, states text[]) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (
    select 1 from public.item_versions v
     where v.id = vid and v.status = any (states) and v.scope_kind <> 'private' and v.scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
  )
$$;
revoke all on function witan_stewards_shared(text, text[]) from public;

-- Stores a link for the caller. The version is held, so that a change of its state comes before the check or ends the link. False when the caller may not.
create function witan_add_delete_link(vid text, link bytea, agent text, at timestamptz, until timestamptz) returns boolean language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform 1 from public.item_versions v where v.id = vid for share;
  if coalesce(current_setting('witan.person', true), '') = '' or not public.witan_stewards_shared(vid, array['published', 'superseded']) then
    return false;
  end if;
  insert into public.delete_links (link_hash, version_id, person_handle, agent_client_id, created_at, expires_at) values (link, vid, current_setting('witan.person', true), agent, at, until);
  return true;
end
$$;
revoke all on function witan_add_delete_link(text, bytea, text, timestamptz, timestamptz) from public;
grant execute on function witan_add_delete_link(text, bytea, text, timestamptz, timestamptz) to witan_app;

-- What a link is for. The hash and the person are one condition, so that another person's visit is one with an unknown link.
create function witan_delete_link(link bytea, at timestamptz) returns table (version_id text, agent_client_id text) language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select l.version_id, l.agent_client_id from public.delete_links l where l.link_hash = link and l.person_handle = current_setting('witan.person', true) and l.expires_at > at
$$;
revoke all on function witan_delete_link(bytea, timestamptz) from public;
grant execute on function witan_delete_link(bytea, timestamptz) to witan_app;

create function witan_drop_delete_links() returns int language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  n int;
begin
  delete from public.delete_links where expires_at < now();
  get diagnostics n = row_count;
  return n;
end
$$;
revoke all on function witan_drop_delete_links() from public;
grant execute on function witan_drop_delete_links() to witan_app;

-- What is built on `root`, whatever state the versions between are in (REQ-SEC-038, REQ-ERA-011): every version whose snapshot names it, by a direct row or by one of the
-- chain, and so on from each of those. The chain of a version names all that its sources name, except what was recorded in a private place (REQ-SEC-059 item 2). Only behind
-- a version that had the root from such a place (`own`) can a name be missing, and there one more step is enough, to those that have that version from another place: who has
-- it from that same private place is its writer, whose notes copy its direct sources and so name the root themselves. Without that exception a writer with thousands of
-- private notes, each of which names all earlier ones, would bring millions of rows. `is not null` changes no answer: it keeps the database from reading, and then
-- dropping, every row of a long chain.
create index version_sources_place on version_sources (source_version_id, recorded_scope_id, version_id);
create function witan_names(root text) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  with near as materialized (
    select d.version_id as i, c.id as own
      from (select distinct s.version_id, s.recorded_scope_id from public.version_sources s where s.source_version_id = root) d
      left join public.scopes c on c.id = d.recorded_scope_id and c.kind = 'private')
  select i from near
  union
  select s.version_id from near n cross join lateral (
    select b.version_id from public.version_sources b where b.source_version_id = n.i and b.recorded_scope_id < n.own
    union all
    select b.version_id from public.version_sources b where b.source_version_id = n.i and b.recorded_scope_id > n.own) s where n.own is not null
$$;
revoke all on function witan_names(text) from public;

-- What a delete of the shared version `root` changes: of those versions the published and the replaced shared ones are hidden, and the waiting ones (`waiting`) go back to
-- their writers (REQ-SEC-051). A private one stays, and so does one that is hidden already. With `only_seen` just what the page may count (REQ-SEC-040): those that the
-- caller may read, reached over direct sources that the caller may read: the versions of their scopes, and the ready proposals that are on their list or their own.
create function witan_built_on(root text, only_seen boolean) returns table (id text, waiting boolean) language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
#variable_conflict use_column
declare
  readable text[] := string_to_array(current_setting('witan.read_scopes', true), ',');
  stewards text[] := string_to_array(current_setting('witan.steward_scopes', true), ',');
  person text := current_setting('witan.person', true);
begin
  if not only_seen then
    return query
      select d.id, d.status = 'pending' from public.witan_names(root) n(i) join public.item_versions d on d.id = n.i
       where d.status = 'pending' or (d.status in ('published', 'superseded') and d.scope_kind <> 'private');
    return;
  end if;
  return query
  with recursive seen as materialized (
    select d.id, d.status = 'pending' as w from public.witan_names(root) n(i) join public.item_versions d on d.id = n.i
     where (d.status in ('published', 'superseded') and d.scope_kind <> 'private' and d.scope_id = any (readable))
        or (d.status = 'pending' and (d.target_scope_id = any (stewards) or d.writer_handle = person) and public.witan_proposal_ready(d.id, d.target_scope_id))
  ), edges as materialized (
    select s.source_version_id as a, c.id as b, c.w from seen c join public.version_sources s on s.version_id = c.id and s.kind <> 'chain'
  ), hit(i, w) as (
    select e.b, e.w from edges e where e.a = root
    union
    select e.b, e.w from hit h join edges e on e.a = h.i where not h.w
  )
  select i, w from hit;
end
$$;
revoke all on function witan_built_on(text, boolean) from public;

-- What the page may count of them. `shown_now`: it is the version of this note that members see now. For a steward of the scope of `vid`, before the erase and in its
-- transaction.
create function witan_delete_affects(vid text) returns table (id text, waiting boolean, shown_now boolean) language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select d.id, b.waiting, d.status = 'published' and d.item_id = r.item_id and d.scope_id = r.scope_id
    from public.witan_built_on(vid, true) b join public.item_versions d on d.id = b.id join public.item_versions r on r.id = vid
   where public.witan_stewards_shared(vid, array['published', 'superseded', 'erased'])
   order by d.id
$$;
revoke all on function witan_delete_affects(text) from public;
grant execute on function witan_delete_affects(text) to witan_app;

-- Locks a shared version that the caller may erase with this link: the version, then its erase lock (`witan_hold_reads`), then the link. In this order, because whoever
-- changes the version's state holds the version before the trigger above asks for its links. No row when the caller may not, for whatever reason.
create function witan_shared_erase_lock(vid text, link bytea, at timestamptz)
  returns table (id text, org_id text, scope_id text, scope_kind text, status text, writer_handle text, target_scope_id text, dek_id text, asked_through text)
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  agent text;
begin
  perform 1 from public.item_versions v where v.id = vid and v.scope_kind <> 'private' for update;
  if not public.witan_stewards_shared(vid, array['published', 'superseded']) then
    return;
  end if;
  perform pg_advisory_xact_lock(hashtextextended('witan.erase.' || vid, 0));
  select l.agent_client_id into agent from public.delete_links l
   where l.link_hash = link and l.version_id = vid and l.person_handle = current_setting('witan.person', true) and l.expires_at > at for update;
  if not found then
    return;
  end if;
  return query select v.id, v.org_id, v.scope_id, v.scope_kind, v.status, v.writer_handle, v.target_scope_id, v.dek_id, agent from public.item_versions v where v.id = vid;
end
$$;
revoke all on function witan_shared_erase_lock(text, bytea, timestamptz) from public;
grant execute on function witan_shared_erase_lock(text, bytea, timestamptz) to witan_app;

-- Makes these versions tombstones, as migration 0090 does for one's own. The caller has decided that they may go and holds their rows; only the functions that do so call this.
create function witan_erase_rows(ids text[], at timestamptz, action text, actor text, agent text, via text) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  with gone as (
    delete from public.version_sources s where s.version_id = any (ids) returning s.version_id, s.source_version_id, s.recorded_scope_id, s.via_version_id, s.kind
  ),
  titles as (
    delete from public.version_listed_scopes l where l.version_id = any (ids) returning l.version_id, l.scope_id
  )
  insert into public.erased_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind)
    select * from gone union all select t.version_id, null, t.scope_id, null, 'listed' from titles t;
  delete from search.entries where version_id = any (ids);
  delete from public.version_citations where version_id = any (ids);
  delete from public.declassifications where proposal_version_id = any (ids);
  delete from public.proposals where version_id = any (ids);
  update public.item_versions v
     set status = 'erased', target_scope_id = null, target_scope_kind = null, agent_client_id = null, agent_level = null, agent_name = null, agent_written = null,
         trust_level = null, version_number = null, supersedes = null, approver_handle = null, body = null, erased_at = at, erase_action_id = action
   where v.id = any (ids);
  insert into public.version_events (version_id, event, actor_handle, agent_client_id, at, channel) select i, 'delete', actor, agent, at, via from unnest(ids) as t(i) order by i;
end
$$;
revoke all on function witan_erase_rows(text[], timestamptz, text, text, text, text) from public;
create or replace function witan_erase_version(vid text, at timestamptz, action text, via text, agent text) returns int language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  ids text[];
begin
  select coalesce(array_agg(l.id), '{}') into ids from public.witan_erase_lock(vid) l;
  if cardinality(ids) > 0 then
    perform public.witan_erase_rows(ids, at, action, current_setting('witan.person', true), agent, via);
  end if;
  return cardinality(ids);
end
$$;

-- The erase of that version. Every link of it ends with its state. False when the caller may not, and then nothing changed.
create function witan_erase_shared(vid text, link bytea, at timestamptz, action text, via text) returns boolean language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  agent text;
begin
  select l.asked_through into agent from public.witan_shared_erase_lock(vid, link, at) l;
  if not found then
    return false;
  end if;
  perform public.witan_erase_rows(array[vid], at, action, current_setting('witan.person', true), agent, via);
  return true;
end
$$;
revoke all on function witan_erase_shared(text, bytea, timestamptz, text, text) from public;
grant execute on function witan_erase_shared(text, bytea, timestamptz, text, text) to witan_app;

-- The two functions below answer only for a shared version that this transaction erased, as the system reject does for a version it moved (migration 0054).
create function witan_shared_erased_here(root text) returns void language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
begin
  if not exists (
    select 1 from public.item_versions v
     where v.id = root and v.status = 'erased' and v.scope_kind <> 'private' and v.xmin::text::bigint = (pg_current_xact_id()::text::bigint % 4294967296)
  ) then
    raise exception 'withhold: the root was not erased in this transaction' using errcode = '42501';
  end if;
end
$$;
revoke all on function witan_shared_erased_here(text) from public;

-- Locks them in ascending version ID, then looks again and locks what the wait let in, until the set does not change. Never a body.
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

-- Hides and returns them. The two lists must be the whole set: a caller can neither leave one out nor name another version. A `withhold` event names nobody and no
-- version, so that it does not tell the stewards of a hidden version who deleted what; a return writes nothing to a history (REQ-WRT-041).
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

-- Which of these versions are in a group or org scope that the caller may read, whatever their state. For the audit view: an admin who may read the place of a hidden note
-- is told that a delete hid one (REQ-AUD-051).
create function witan_versions_in_readable(ids text[]) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select v.id from public.item_versions v where v.id = any (ids) and v.scope_kind <> 'private' and v.scope_id = any (string_to_array(current_setting('witan.read_scopes', true), ','))
$$;
revoke all on function witan_versions_in_readable(text[]) from public;
grant execute on function witan_versions_in_readable(text[]) to witan_app;

-- Down Migration
drop function witan_versions_in_readable(text[]);
drop function witan_withhold_apply(text, text[], text[], timestamptz);
drop function witan_withhold_plan(text);
drop function witan_shared_erased_here(text);
drop function witan_erase_shared(text, bytea, timestamptz, text, text);
drop function witan_shared_erase_lock(text, bytea, timestamptz);
create or replace function witan_erase_version(vid text, at timestamptz, action text, via text, agent text) returns int language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  ids text[];
begin
  select coalesce(array_agg(l.id), '{}') into ids from public.witan_erase_lock(vid) l;
  if cardinality(ids) = 0 then
    return 0;
  end if;
  with gone as (
    delete from public.version_sources s where s.version_id = any (ids) returning s.version_id, s.source_version_id, s.recorded_scope_id, s.via_version_id, s.kind
  ),
  titles as (
    delete from public.version_listed_scopes l where l.version_id = any (ids) returning l.version_id, l.scope_id
  )
  insert into public.erased_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind)
    select * from gone union all select t.version_id, null, t.scope_id, null, 'listed' from titles t;
  delete from search.entries where version_id = any (ids);
  delete from public.version_citations where version_id = any (ids);
  delete from public.declassifications where proposal_version_id = any (ids);
  delete from public.proposals where version_id = any (ids);
  update public.item_versions v
     set status = 'erased', target_scope_id = null, target_scope_kind = null, agent_client_id = null, agent_level = null, agent_name = null, agent_written = null,
         trust_level = null, version_number = null, supersedes = null, approver_handle = null, body = null, erased_at = at, erase_action_id = action
   where v.id = any (ids);
  insert into public.version_events (version_id, event, actor_handle, agent_client_id, at, channel)
    select i, 'delete', current_setting('witan.person', true), agent, at, via from unnest(ids) as t(i) order by i;
  return cardinality(ids);
end
$$;
drop function witan_erase_rows(text[], timestamptz, text, text, text, text);
drop function witan_delete_affects(text);
drop function witan_built_on(text, boolean);
drop function witan_names(text);
drop index version_sources_place;
drop function witan_drop_delete_links();
drop function witan_delete_link(bytea, timestamptz);
drop function witan_add_delete_link(text, bytea, text, timestamptz, timestamptz);
drop function witan_stewards_shared(text, text[]);
drop trigger item_versions_end_delete_links on item_versions;
drop function delete_links_end();
drop table delete_links;
