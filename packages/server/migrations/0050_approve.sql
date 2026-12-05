-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 10: a steward publishes a pending version (T3, REQ-WRT-013, 020 to 024, REQ-SEC-029, 030). The steward's connection is the app role under forced
-- row-level security, like every other path: the change is allowed by policies that state their whole condition in WITH CHECK (permissive policies are OR'd
-- per clause, not matched in pairs, so a policy that checked only its USING could be combined with another policy's WITH CHECK, Kai's rule), and a trigger
-- fixes which status changes the app role may make at all.

-- The proposal reference (REQ-SEC-029): random, new for every opening of a proposal, so a form loaded before a withdrawal and re-proposal of the same version
-- names a reference that no longer exists. It is the lookup value of the confirm form, not a secret and not derived from anything.
alter table proposals add column ref uuid not null default gen_random_uuid();
grant update (ref) on proposals to witan_app;

-- The app role changes a version's status along three edges only: private to pending (propose), pending to published (approve) and, with Task 15,
-- pending to private (reject, withdraw). A pending row never stays pending through an app-role update, so no policy can retarget a proposal without its
-- requirements being computed again, and a private row is never published directly. The owner and the other roles (maintenance, erasure, rollback) are not
-- restricted here.
create function item_versions_app_edges() returns trigger language plpgsql as $$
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
  -- A pending version is published into the scope it was proposed to, with its writer, organisation and data key unchanged: no policy can see the old row, so
  -- this is where the new scope is tied to the old target.
  if current_user = 'witan_app' and old.status = 'pending' and new.status = 'published' and (
       new.scope_id is distinct from old.target_scope_id or new.scope_kind is distinct from old.target_scope_kind
    or new.writer_handle is distinct from old.writer_handle or new.org_id is distinct from old.org_id or new.dek_id is distinct from old.dek_id
  ) then
    raise exception 'the app role may publish a version only into the scope it was proposed to' using errcode = '42501';
  end if;
  return new;
end $$;
create trigger item_versions_app_edges before update on item_versions for each row execute function item_versions_app_edges();

-- A group or org scope of the given organisation, whatever scopes the caller's connection reads (a steward's connection reads none of them as such).
create function witan_scope_of_org(sid text, org text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (select 1 from public.scopes s where s.id = sid and s.org_id = org and s.kind in ('group', 'org'))
$$;
revoke all on function witan_scope_of_org(text, text) from public;
grant execute on function witan_scope_of_org(text, text) to witan_app;

-- Publication changes exactly these columns of a pending version (the scope moves from the writer's private scope to the target).
grant update (status, scope_id, scope_kind, target_scope_id, target_scope_kind, trust_level, version_number, approver_handle, approved_at) on item_versions to witan_app;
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

-- Whether the caller has just published this version (a published version of the caller as approver, at that time when given). A function, because the
-- steward's connection does not read the published version through its own read scopes, and the two policies below must not depend on that.
create function witan_caller_approved_version(vid text, at timestamptz) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (
    select 1 from public.item_versions v
     where v.id = vid and v.status = 'published' and v.approver_handle = current_setting('witan.person', true)
       and (at is null or v.approved_at = at)
  )
$$;
revoke all on function witan_caller_approved_version(text, timestamptz) from public;
grant execute on function witan_caller_approved_version(text, timestamptz) to witan_app;

-- The proposal closes as `approved`, by the same steward, once the caller has published the version (so it is changed after the version is: the readiness
-- of a proposal needs it open, and the version's own policy needs it ready). The column grant on `state`, `decided_at` and `decided_by` is migration 0042's.
create policy proposals_app_approve on proposals for update to witan_app
  using (
    state = 'open'
    and target_scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
    and witan_caller_approved_version(version_id, null)
  )
  with check (
    state = 'approved'
    and decided_by = current_setting('witan.person', true)
    and decided_at is not null
    and target_scope_id = any (string_to_array(current_setting('witan.steward_scopes', true), ','))
    and witan_caller_approved_version(version_id, null)
  );

-- The approve event is the steward's, on the version they just published.
create policy version_events_app_approve on version_events for insert to witan_app
  with check (event = 'approve' and actor_handle = current_setting('witan.person', true) and witan_caller_approved_version(version_id, at));

-- Down Migration
drop policy version_events_app_approve on version_events;
drop policy proposals_app_approve on proposals;
drop function witan_caller_approved_version(text, timestamptz);
drop policy item_versions_app_approve on item_versions;
drop function witan_scope_of_org(text, text);
revoke update (scope_id, scope_kind, trust_level, version_number, approver_handle, approved_at) on item_versions from witan_app;
drop trigger item_versions_app_edges on item_versions;
drop function item_versions_app_edges();
revoke update (ref) on proposals from witan_app;
alter table proposals drop column ref;
