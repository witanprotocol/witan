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

-- Down Migration
drop function witan_supersede_private(text, timestamptz, text);
drop policy item_versions_app_select on item_versions;
create policy item_versions_app_select on item_versions for select to witan_app using (
  (status = 'published' and scope_id = any (string_to_array(current_setting('witan.read_scopes', true), ',')))
  or (status in ('private', 'pending')
      and scope_id = current_setting('witan.private_scope', true)
      and writer_handle = current_setting('witan.person', true))
);
alter table item_versions drop column superseded_at;
