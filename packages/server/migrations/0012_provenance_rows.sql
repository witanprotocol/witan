-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Write-time provenance (REQ-PROV-007, 011; REQ-SEC-050, 059). The effective source set follows the writer's own private versions, and the source chain
-- copies each source's own chain. Those source records must be read for the person whatever the agent of this request may read: a version the
-- person read through another agent, or one of their own private notes while this agent has no `read` on `private`, is invisible to this request's
-- row-level security, and a source chain missing its taint is exactly the laundering the chain exists to stop (TC-LEAK-037, TC-POIS-006).
--
-- The function returns only source records (version IDs and recorded scope IDs, class M, no content), only for versions the person wrote in a
-- private scope or has read (an entry in their own read log), and only to the app role. The rows are copied into the new version's own snapshot
-- and never returned in a tool result.
create function witan_source_rows(ids text[]) returns setof version_sources language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select s.*
    from public.version_sources s
   where s.version_id = any (ids)
     and nullif(current_setting('witan.person', true), '') is not null
     and (
       exists (
         select 1 from public.item_versions v
          where v.id = s.version_id and v.scope_kind = 'private' and v.writer_handle = current_setting('witan.person', true)
       )
       or exists (
         select 1 from readlog.entries e
          where e.version_id = s.version_id and e.person_handle = current_setting('witan.person', true)
       )
     )
$$;
revoke all on function witan_source_rows(text[]) from public;
grant execute on function witan_source_rows(text[]) to witan_app;

-- Down Migration
drop function witan_source_rows(text[]);
