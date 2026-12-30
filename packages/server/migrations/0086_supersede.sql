-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Replaced versions (T5, T6): who reads them, when they were replaced, and the two steps that replace one.

-- When the version was replaced. Null for a version that is not `superseded`.
alter table item_versions add column superseded_at timestamptz;

-- A replaced version stays readable for whoever could read it before (REQ-AUTHZ-002, REQ-RET-005): the members of its group or org scope, and the
-- writer alone for a replaced draft in their private scope. Search keeps its own filter on the status, so it returns none of them.
drop policy item_versions_app_select on item_versions;
create policy item_versions_app_select on item_versions for select to witan_app using (
  (status in ('published', 'superseded') and scope_id = any (string_to_array(current_setting('witan.read_scopes', true), ',')))
  or (status in ('private', 'pending', 'superseded')
      and scope_id = current_setting('witan.private_scope', true)
      and writer_handle = current_setting('witan.person', true))
);

-- T6: a private version of the caller's own is replaced, in the transaction that stores its correction (REQ-WRT-031). A definer function because the app role
-- may not make this move itself (migration 0054). `witan.private_scope` is set only when the caller may read the private scope, the agent included. False when the
-- version is not the caller's, is not private any more, or is itself a correction of a version in a group or org scope (REQ-WRT-033): then nothing changed.
create function witan_supersede_private(vid text, at timestamptz, agent text) returns boolean language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  person text := current_setting('witan.person', true);
  moved integer;
begin
  update public.item_versions v set status = 'superseded', superseded_at = at
   where v.id = vid and v.status = 'private' and v.writer_handle = person and v.scope_id = current_setting('witan.private_scope', true)
     and (v.supersedes is null or exists (select 1 from public.item_versions p where p.id = v.supersedes and p.scope_kind = 'private'));
  get diagnostics moved = row_count;
  if moved <> 1 then
    return false;
  end if;
  -- Search returns no replaced version (REQ-RET-003), so its row goes, as a rebuild would leave it out.
  delete from search.entries where version_id = vid;
  insert into public.version_events (version_id, event, actor_handle, agent_client_id, at, channel) values (vid, 'supersede', person, agent, at, 'mcp');
  return true;
end
$$;
revoke all on function witan_supersede_private(text, timestamptz, text) from public;
grant execute on function witan_supersede_private(text, timestamptz, text) to witan_app;

-- T5: a steward publishes a correction of a version in the scope they steward, and that version is replaced in the same transaction (REQ-WRT-031).

-- Locks the version that this pending version corrects, and says where it is now. For the stewards of the target only; no row for a version that corrects none.
-- A definer function because a steward's connection has no update policy for a published version, and PostgreSQL asks for one for a row lock too.
create function witan_lock_predecessor(vid text) returns table (id text, scope_id text, scope_kind text, status text) language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  select p.id, p.scope_id, p.scope_kind, p.status
    from public.item_versions p
   where p.id = (select v.supersedes from public.item_versions v
                  where v.id = vid and v.status = 'pending' and v.target_scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ',')))
     for update
$$;
revoke all on function witan_lock_predecessor(text) from public;
grant execute on function witan_lock_predecessor(text) to witan_app;

-- The number this version gets when it is published in this scope (REQ-ITEM-022): one more than the versions of its note that were published there before.
-- Null, so that no number fits, when it corrects a shared version that is not the current one of that scope. For the stewards of the scope only.
create function witan_next_version(vid text, sid text) returns int language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select 1 + coalesce((select max(x.version_number) from public.item_versions x where x.item_id = v.item_id and x.scope_id = sid and x.id <> v.id), 0)
    from public.item_versions v
    left join public.item_versions p on p.id = v.supersedes
   where v.id = vid and sid = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
     and (v.supersedes is null or p.scope_kind = 'private' or (p.status = 'published' and p.scope_id = sid))
$$;
revoke all on function witan_next_version(text, text) from public;
grant execute on function witan_next_version(text, text) to witan_app;
-- "Which version replaced this one" is asked on every read.
create index item_versions_supersedes on item_versions (supersedes) where supersedes is not null;
create unique index item_versions_number on item_versions (item_id, scope_id, version_number) where version_number is not null;

drop policy item_versions_app_approve on item_versions;
create policy item_versions_app_approve on item_versions for update to witan_app
  using (
    status = 'pending'
    and target_scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
    and witan_proposal_ready(id, target_scope_id)
  )
  with check (
    status = 'published'
    and target_scope_id is null
    and approver_handle = current_setting('witan.person', true)
    and approved_at is not null
    and version_number = witan_next_version(id, scope_id)
    and trust_level = 'reviewed'
    and scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
    and witan_scope_of_org(scope_id, org_id)
  );

-- The version that the caller's own approval replaces: only for a correction this steward published at that moment, and only its predecessor in the same scope.
-- False when there is none to replace: then nothing changed.
create function witan_supersede_published(successor text, at timestamptz) returns boolean language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  person text := current_setting('witan.person', true);
  replaced text;
begin
  update public.item_versions p set status = 'superseded', superseded_at = at
    from public.item_versions v
   where v.id = successor and v.status = 'published' and v.approver_handle = person and v.approved_at = at
     and v.scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
     and p.id = v.supersedes and p.status = 'published' and p.scope_id = v.scope_id
  returning p.id into replaced;
  if replaced is null then
    return false;
  end if;
  delete from search.entries where version_id = replaced;
  insert into public.version_events (version_id, event, actor_handle, at, channel) values (replaced, 'supersede', person, at, 'approval_page');
  return true;
end
$$;
revoke all on function witan_supersede_published(text, timestamptz) from public;
grant execute on function witan_supersede_published(text, timestamptz) to witan_app;

-- Down Migration
drop function witan_supersede_published(text, timestamptz);
drop policy item_versions_app_approve on item_versions;
create policy item_versions_app_approve on item_versions for update to witan_app
  using (
    status = 'pending'
    and target_scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
    and witan_proposal_ready(id, target_scope_id)
  )
  with check (
    status = 'published'
    and target_scope_id is null
    and approver_handle = current_setting('witan.person', true)
    and approved_at is not null
    and version_number = 1
    and trust_level = 'reviewed'
    and scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
    and witan_scope_of_org(scope_id, org_id)
  );
drop index item_versions_number;
drop index item_versions_supersedes;
drop function witan_next_version(text, text);
drop function witan_lock_predecessor(text);
drop function witan_supersede_private(text, timestamptz, text);
drop policy item_versions_app_select on item_versions;
create policy item_versions_app_select on item_versions for select to witan_app using (
  (status = 'published' and scope_id = any (string_to_array(current_setting('witan.read_scopes', true), ',')))
  or (status in ('private', 'pending')
      and scope_id = current_setting('witan.private_scope', true)
      and writer_handle = current_setting('witan.person', true))
);
alter table item_versions drop column superseded_at;
