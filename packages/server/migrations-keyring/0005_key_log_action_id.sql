-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The key lifecycle log entry of a change an audited action makes carries the action's `action_id` (BP-27, REQ-AUD-021, REQ-CRYPT-072): a record of an
-- action whose first effect is outside the item store, with no entry carrying its `action_id` and no `action.failed` record, points at a change that
-- did not complete. Class M (an opaque action ID, no person or content). The column is nullable: most entries belong to no audited action. The serving
-- role's INSERT on the table already covers it; it still has no SELECT.
alter table key_log add column action_id text;
create index key_log_action_id on key_log (action_id) where action_id is not null;

-- Down Migration
alter table key_log drop column action_id;
