-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 3R (REQ-SEC-062 item 3, REQ-AUD-023): the password cap is applied with its audit record. The reservation that reaches the cap sets
-- `pw_cap_reservation` (its ID) and `pw_cap_at` and commits before the password is checked; the disable (`pw_disabled`) and its record commit in one
-- transaction afterwards. Both columns are class M (an ID of this attempt and a time); `witan_app` already holds select, insert and update on the table.
alter table account_guard add column pw_cap_reservation uuid, add column pw_cap_at timestamptz;
create index account_guard_cap on account_guard (pw_cap_at) where pw_cap_reservation is not null;

-- Down Migration
drop index account_guard_cap;
alter table account_guard drop column pw_cap_at, drop column pw_cap_reservation;
