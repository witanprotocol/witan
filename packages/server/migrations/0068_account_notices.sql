-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 (slice 3) Task 8: the notices of the admin account actions (Uma I4): made an administrator and no longer one, account turned back on and turned
-- off, and signed out everywhere by an administrator. Enum values, class M like the others of the column. The app role gains the steward role writes of
-- the account and scope screens (REQ-PRIN-032); `scope_stewards` holds ids only. Its generation trigger (0064) raises the scope's `generation`, so the
-- writer may update that one column and no other of `scopes`.
alter table notices drop constraint notices_kind_check;
alter table notices add constraint notices_kind_check check (kind in (
  'password_reenabled', 'factor_bound', 'factor_removed', 'factor_disabled', 'factors_reset', 'recovery_used', 'recovery_codes_reissued', 'first_factor_privileged',
  'password_changed', 'setup_completed', 'setup_code_stopped',
  'admin_granted', 'admin_removed', 'account_enabled', 'account_disabled', 'signed_out_everywhere'
));
grant insert, delete on scope_stewards to witan_app;
grant update (generation) on scopes to witan_app;

-- Down Migration
revoke update (generation) on scopes from witan_app;
revoke insert, delete on scope_stewards from witan_app;
delete from notices where kind in ('admin_granted', 'admin_removed', 'account_enabled', 'account_disabled', 'signed_out_everywhere');
alter table notices drop constraint notices_kind_check;
alter table notices add constraint notices_kind_check check (kind in (
  'password_reenabled', 'factor_bound', 'factor_removed', 'factor_disabled', 'factors_reset', 'recovery_used', 'recovery_codes_reissued', 'first_factor_privileged',
  'password_changed', 'setup_completed', 'setup_code_stopped'
));
