-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The app role and row-level security (REQ-AUTHZ-021, REQ-SEC-013). RLS is the second line behind the enforcement point: the app role sees an
-- item-store row only when the enforcement point has set the request's settings in the current transaction. Forced, so the owner is subject to it
-- too (the server refuses to start unless the owner has SUPERUSER or BYPASSRLS, so the startup key-state checks still see every row).
-- Every policy names its role: a policy with no role clause applies to PUBLIC, and allow policies combine with OR.
--
-- Settings, set with set_config(..., true) in the request's transaction (an unset or empty value matches nothing):
--   witan.read_scopes    comma separated IDs of the group and org scopes in (user readable) AND (agent readable)
--   witan.person         the verified person handle
--   witan.private_scope  the caller's private scope, only when the agent may read it
--   witan.own_scope      the caller's private scope, always (the only scope this request may write into)

do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'witan_app') then create role witan_app nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'witan_indexer') then create role witan_indexer nologin; end if;
end $$;

-- Slice 1 tables: the server reads and writes them as before, as the app role now. No truncate for anyone.
grant select, insert, update, delete on persons, users, groups, group_members, page_sessions, oauth_clients, oauth_sessions, oauth_codes,
  oauth_refresh_tokens, oauth_consents, org to witan_app;
grant select on signing_key_upgrade_note to witan_app;

-- Scopes and the agent registry. Items are never updated or deleted by the app role in 2a.
grant select, insert on scopes to witan_app;
grant select on scope_groups, scope_stewards to witan_app;
grant select, insert, update on agents to witan_app;
grant select, delete on agent_grants to witan_app;
grant select, insert, update on integrity_alerts to witan_app;
grant select, insert on item_versions, version_sources, version_citations, version_events, proposals to witan_app;

-- The app role may create exactly one kind of scope: the signed-in person's own private scope.
create function scopes_app_insert_guard() returns trigger language plpgsql as $$
begin
  if current_user = 'witan_app' and not (new.kind = 'private' and new.owner_handle = current_setting('witan.person', true)) then
    raise exception 'witan_app may create only the private scope of the signed-in person';
  end if;
  return new;
end $$;
create trigger scopes_app_insert_guard before insert on scopes for each row execute function scopes_app_insert_guard();

-- The projection rebuild role reads the item rows it indexes and nothing else here (Task 6 adds its grants on the search schema).
grant select on item_versions to witan_indexer;

alter table item_versions enable row level security;
alter table item_versions force row level security;
alter table version_sources enable row level security;
alter table version_sources force row level security;
alter table version_citations enable row level security;
alter table version_citations force row level security;
alter table version_events enable row level security;
alter table version_events force row level security;
alter table proposals enable row level security;
alter table proposals force row level security;
alter table readlog.entries enable row level security;
alter table readlog.entries force row level security;

-- item_versions: the Task 6 search filter. Published versions in the readable scope set, plus the caller's own private and pending versions
-- when the agent may read the private scope (matched on the scope ID and the writer handle).
create policy item_versions_app_select on item_versions for select to witan_app using (
  (status = 'published' and scope_id = any (string_to_array(current_setting('witan.read_scopes', true), ',')))
  or (status in ('private', 'pending')
      and scope_id = current_setting('witan.private_scope', true)
      and writer_handle = current_setting('witan.person', true))
);
create policy item_versions_app_insert on item_versions for insert to witan_app with check (
  status in ('private', 'pending')
  and scope_id = current_setting('witan.own_scope', true)
  and writer_handle = current_setting('witan.person', true)
);
-- The one policy that is literally `true`: the projection rebuild must see every live version (REQ-CRYPT-012).
create policy item_versions_indexer_select on item_versions for select to witan_indexer using (true);

-- True when the version is the caller's own write in the caller's own private scope. Reads item_versions as its owner, so a request whose agent may
-- not read the private scope can still store the sources of the version it has just written (REQ-TOOL-104).
create function witan_caller_wrote_version(vid text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (
    select 1 from public.item_versions v
     where v.id = vid
       and v.writer_handle = current_setting('witan.person', true)
       and v.scope_id = current_setting('witan.own_scope', true)
  )
$$;
revoke all on function witan_caller_wrote_version(text) from public;
grant execute on function witan_caller_wrote_version(text) to witan_app;

-- Child tables: a row is visible exactly when its version is (the subquery runs under the same policy). Insert: only the caller's own write.
create policy version_sources_app_select on version_sources for select to witan_app using (
  exists (select 1 from item_versions v where v.id = version_sources.version_id)
);
create policy version_sources_app_insert on version_sources for insert to witan_app with check (witan_caller_wrote_version(version_sources.version_id));
create policy version_citations_app_select on version_citations for select to witan_app using (
  exists (select 1 from item_versions v where v.id = version_citations.version_id)
);
create policy version_citations_app_insert on version_citations for insert to witan_app with check (witan_caller_wrote_version(version_citations.version_id));
create policy version_events_app_select on version_events for select to witan_app using (
  exists (select 1 from item_versions v where v.id = version_events.version_id)
);
create policy version_events_app_insert on version_events for insert to witan_app with check (witan_caller_wrote_version(version_events.version_id));
create policy proposals_app_select on proposals for select to witan_app using (
  exists (select 1 from item_versions v where v.id = proposals.version_id)
);
create policy proposals_app_insert on proposals for insert to witan_app with check (
  witan_caller_wrote_version(proposals.version_id) and proposals.writer_handle = current_setting('witan.person', true)
);

-- The read log: a person sees and writes only their own entries. (Partitions are reached through the parent only; the app role holds no grant on them.)
create policy readlog_entries_app_select on readlog.entries for select to witan_app using (person_handle = current_setting('witan.person', true));
create policy readlog_entries_app_insert on readlog.entries for insert to witan_app with check (person_handle = current_setting('witan.person', true));

-- Down Migration
drop policy readlog_entries_app_insert on readlog.entries;
drop policy readlog_entries_app_select on readlog.entries;
drop policy proposals_app_insert on proposals;
drop policy proposals_app_select on proposals;
drop policy version_events_app_insert on version_events;
drop policy version_events_app_select on version_events;
drop policy version_citations_app_insert on version_citations;
drop policy version_citations_app_select on version_citations;
drop policy version_sources_app_insert on version_sources;
drop policy version_sources_app_select on version_sources;
drop function witan_caller_wrote_version(text);
drop policy item_versions_indexer_select on item_versions;
drop policy item_versions_app_insert on item_versions;
drop policy item_versions_app_select on item_versions;
alter table readlog.entries no force row level security;
alter table readlog.entries disable row level security;
alter table proposals disable row level security;
alter table version_events disable row level security;
alter table version_citations disable row level security;
alter table version_sources disable row level security;
alter table item_versions disable row level security;
drop trigger scopes_app_insert_guard on scopes;
drop function scopes_app_insert_guard();
