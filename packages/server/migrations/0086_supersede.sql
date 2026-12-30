-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Replaced versions (T5, T6): who reads them, and when they were replaced.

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

-- Down Migration
drop policy item_versions_app_select on item_versions;
create policy item_versions_app_select on item_versions for select to witan_app using (
  (status = 'published' and scope_id = any (string_to_array(current_setting('witan.read_scopes', true), ',')))
  or (status in ('private', 'pending')
      and scope_id = current_setting('witan.private_scope', true)
      and writer_handle = current_setting('witan.person', true))
);
alter table item_versions drop column superseded_at;
