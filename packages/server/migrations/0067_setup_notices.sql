-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 (slice 3) Task 7: the notices to every admin that an account's setup completed and that its setup code was voided after too many attempts
-- (REQ-PRIN-029 items 4.3 and 5). Enum values, class M like the others of the column; no new right and no class S column, so nothing of class S can
-- reach `pg_statistic`.
alter table notices drop constraint notices_kind_check;
alter table notices add constraint notices_kind_check check (kind in (
  'password_reenabled', 'factor_bound', 'factor_removed', 'factor_disabled', 'factors_reset', 'recovery_used', 'recovery_codes_reissued', 'first_factor_privileged',
  'password_changed', 'setup_completed', 'setup_code_stopped'
));

-- Down Migration
delete from notices where kind in ('setup_completed', 'setup_code_stopped');
alter table notices drop constraint notices_kind_check;
alter table notices add constraint notices_kind_check check (kind in (
  'password_reenabled', 'factor_bound', 'factor_removed', 'factor_disabled', 'factors_reset', 'recovery_used', 'recovery_codes_reissued', 'first_factor_privileged',
  'password_changed'
));
