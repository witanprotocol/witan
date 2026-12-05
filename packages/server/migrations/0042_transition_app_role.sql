-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 fix round 1, item 1: a version transition runs as `witan_app` under forced row-level security, like every other request path; no owner connection
-- exists once the server runs (the 2a rule of three database roles). The transition changes only what a proposal changes: the state and target of the
-- caller's own private version, its proposal row and its declassification requirements. Column grants name those columns and nothing else, so the
-- sealed body, the data key ID and the scope of a version cannot be updated by this role, whatever the code does. Each update policy names the role and
-- ties the row to the signed-in person's request settings (`witan.person`, `witan.own_scope`), which the transition applies before its first statement.
-- Approve and reject (Tasks 10 and 15) add their own grants and policies with their own tasks.
grant update (status, target_scope_id, target_scope_kind) on item_versions to witan_app;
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

-- Opening a proposal again after a withdrawal or a rejection: the caller's own proposal, back to `open` for a target, requirements marked computed.
grant update (target_scope_id, state, decided_at, decided_by, requirements_computed_at) on proposals to witan_app;
create policy proposals_app_reopen on proposals for update to witan_app
  using (writer_handle = current_setting('witan.person', true) and witan_caller_wrote_version(version_id))
  with check (
    writer_handle = current_setting('witan.person', true)
    and state = 'open' and decided_at is null and decided_by is null
    and witan_caller_wrote_version(version_id)
  );

-- Requirements of the caller's own proposal: set again to `required`, or `void` when no longer needed. Never `confirmed` or `rejected` (that is the
-- steward's page, Task 11), so an app-role statement cannot confirm a requirement.
grant update (state, confirmed_by, confirmed_at, created_at) on declassifications to witan_app;
create policy declassifications_app_update on declassifications for update to witan_app
  using (witan_caller_wrote_version(proposal_version_id))
  with check (state in ('required', 'void') and confirmed_by is null and confirmed_at is null and witan_caller_wrote_version(proposal_version_id));

-- Down Migration
drop policy declassifications_app_update on declassifications;
revoke update (state, confirmed_by, confirmed_at, created_at) on declassifications from witan_app;
drop policy proposals_app_reopen on proposals;
revoke update (target_scope_id, state, decided_at, decided_by, requirements_computed_at) on proposals from witan_app;
drop policy item_versions_app_propose on item_versions;
revoke update (status, target_scope_id, target_scope_kind) on item_versions from witan_app;
