-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 9: a steward reads a pending version of someone else only when it is ready, and a source steward reads a proposal only while one of its
-- requirements for that recorded scope is still open (REQ-AUTHZ-002, 022, REQ-SEC-037, REQ-SEC-052). Readiness is computed live on every read and
-- never stored (Kai PB1). Two request settings, both unset for an ordinary request (an unset or empty value matches nothing):
--   witan.steward_scopes  comma separated IDs of the scopes the person stewards now, set from live facts; a tool request sets only those that the user
--                         AND the agent may read, a page request sets all of them
--   witan.declass_scope   one recorded scope ID, set only by the declassification page after its own qualification check; a tool never sets it (Kai PI11)
-- The child tables (sources, citations, events, proposals, declassifications) already follow the visibility of their version, so these two policies
-- on item_versions carry them. Every policy names its role.

-- Ready for the stewards of `target`: still pending for that target; requirements computed (Kai PI10), none required or rejected; and no version of
-- its source snapshot is, now, a pending version of another writer (REQ-SEC-052: the writer's own pending sources are theirs to see). A chain entry
-- counts as well: a pending version behind a removed one fails closed. Reads the tables as its owner, so the request's own visibility does not matter.
create function witan_proposal_ready(vid text, target text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (
    select 1
      from public.item_versions v
      join public.proposals p on p.version_id = v.id
     where v.id = vid and v.status = 'pending' and v.target_scope_id = target
       and p.state = 'open' and p.requirements_computed_at is not null
       and not exists (select 1 from public.declassifications d where d.proposal_version_id = v.id and d.state in ('required', 'rejected'))
       and not exists (
             select 1 from public.version_sources s join public.item_versions x on x.id = s.source_version_id
              where s.version_id = v.id and x.status = 'pending' and x.writer_handle <> v.writer_handle
           )
  )
$$;
revoke all on function witan_proposal_ready(text, text) from public;
grant execute on function witan_proposal_ready(text, text) to witan_app;

-- True while a proposal that is pending has an open requirement for this recorded scope.
create function witan_declass_open(vid text, recorded text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce(recorded, '') <> '' and exists (
    select 1
      from public.item_versions v
      join public.proposals p on p.version_id = v.id and p.state = 'open'
      join public.declassifications d on d.proposal_version_id = v.id
     where v.id = vid and v.status = 'pending' and d.recorded_scope_id = recorded and d.state = 'required'
  )
$$;
revoke all on function witan_declass_open(text, text) from public;
grant execute on function witan_declass_open(text, text) to witan_app;

create policy item_versions_app_steward_select on item_versions for select to witan_app using (
  status = 'pending'
  and target_scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
  and witan_proposal_ready(id, target_scope_id)
);
create policy item_versions_app_declass_select on item_versions for select to witan_app using (
  status = 'pending' and witan_declass_open(id, current_setting('witan.declass_scope', true))
);

-- Down Migration
drop policy item_versions_app_declass_select on item_versions;
drop policy item_versions_app_steward_select on item_versions;
drop function witan_declass_open(text, text);
drop function witan_proposal_ready(text, text);
