-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 fix round 3, item 1 (Kai R2-1, R2-2, R2-3): the writer's connection changes a proposal and its requirements only while the version is still
-- `private`. A pending version's requirements are the steward's to confirm (Task 11) and the system's to void (Tasks 12, 15, through their own definer
-- functions); a statement on the writer's connection that voided one would make the proposal ready with no source steward consulted.
create function witan_caller_private_version(vid text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (
    select 1 from public.item_versions v
     where v.id = vid
       and v.status = 'private'
       and v.writer_handle = current_setting('witan.person', true)
       and v.scope_id = current_setting('witan.own_scope', true)
  )
$$;
revoke all on function witan_caller_private_version(text) from public;
grant execute on function witan_caller_private_version(text) to witan_app;

-- R2-2: reopening checks the current state, through the same helper: only while the version is private again (after a withdrawal or a rejection).
drop policy proposals_app_reopen on proposals;
create policy proposals_app_reopen on proposals for update to witan_app
  using (writer_handle = current_setting('witan.person', true) and witan_caller_private_version(version_id))
  with check (
    writer_handle = current_setting('witan.person', true)
    and state = 'open' and decided_at is null and decided_by is null
    and witan_caller_private_version(version_id)
  );

-- R2-1: the same for the requirements. Every new policy for witan_app on these tables states its whole condition in its WITH CHECK as well as its USING
-- (permissive policies are OR'd per clause, not matched in pairs).
drop policy declassifications_app_update on declassifications;
create policy declassifications_app_update on declassifications for update to witan_app
  using (witan_caller_private_version(proposal_version_id))
  with check (state in ('required', 'void') and confirmed_by is null and confirmed_at is null and witan_caller_private_version(proposal_version_id));

-- R2-3: a proposal's target scope belongs to the version's own organisation (decide checks it too; the policy is the wall).
drop policy item_versions_app_propose on item_versions;
create policy item_versions_app_propose on item_versions for update to witan_app
  using (
    status = 'private'
    and scope_id = current_setting('witan.own_scope', true)
    and writer_handle = current_setting('witan.person', true)
  )
  with check (
    status = 'pending'
    and target_scope_id is not null
    and scope_id = current_setting('witan.own_scope', true)
    and writer_handle = current_setting('witan.person', true)
    and exists (select 1 from scopes s where s.id = item_versions.target_scope_id and s.org_id = item_versions.org_id)
  );

-- Down Migration
drop policy item_versions_app_propose on item_versions;
create policy item_versions_app_propose on item_versions for update to witan_app
  using (
    status = 'private'
    and scope_id = current_setting('witan.own_scope', true)
    and writer_handle = current_setting('witan.person', true)
  )
  with check (
    status = 'pending'
    and target_scope_id is not null
    and scope_id = current_setting('witan.own_scope', true)
    and writer_handle = current_setting('witan.person', true)
  );
drop policy declassifications_app_update on declassifications;
create policy declassifications_app_update on declassifications for update to witan_app
  using (witan_caller_wrote_version(proposal_version_id))
  with check (state in ('required', 'void') and confirmed_by is null and confirmed_at is null and witan_caller_wrote_version(proposal_version_id));
drop policy proposals_app_reopen on proposals;
create policy proposals_app_reopen on proposals for update to witan_app
  using (writer_handle = current_setting('witan.person', true) and witan_caller_wrote_version(version_id))
  with check (
    writer_handle = current_setting('witan.person', true)
    and state = 'open' and decided_at is null and decided_by is null
    and witan_caller_wrote_version(version_id)
  );
drop function witan_caller_private_version(text);
