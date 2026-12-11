-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Alpha.2 T21 (REQ-PRIN-035 item 5, REQ-CRYPT-112): the notice to every admin that the local operator registered a pre-registered client, or changed one.
-- Column class (REQ-CRYPT-013): `client_id` is class M, the ID of a pre-registered client that the command limits to 1 to 64 ASCII letters, digits, `-` and
-- `_` (so a mail client cannot read it as a link); `client_fields` is class M, the names of the fields that changed, sorted and joined with `+`. A notice
-- holds no display name, redirect URI or host.
alter table notices drop constraint notices_kind_check;
alter table notices add constraint notices_kind_check check (kind in (
  'password_reenabled', 'factor_bound', 'factor_removed', 'factor_disabled', 'factors_reset', 'recovery_used', 'recovery_codes_reissued', 'first_factor_privileged',
  'password_changed', 'setup_completed', 'setup_code_stopped',
  'admin_granted', 'admin_removed', 'account_enabled', 'account_disabled', 'signed_out_everywhere',
  'signing_key_rotated', 'signing_key_revoked',
  'client_registered', 'client_changed'
));
alter table notices add column client_id text check (client_id is null or (kind in ('client_registered', 'client_changed') and client_id ~ '^[A-Za-z0-9_-]{1,64}$'));
alter table notices add column client_fields text check (
  client_fields is null or (kind = 'client_changed' and client_fields ~ '^(auth_method|name|redirect_uris)([+](auth_method|name|redirect_uris))*$')
);

-- Down Migration
delete from notices where kind in ('client_registered', 'client_changed');
alter table notices drop column client_fields;
alter table notices drop column client_id;
alter table notices drop constraint notices_kind_check;
alter table notices add constraint notices_kind_check check (kind in (
  'password_reenabled', 'factor_bound', 'factor_removed', 'factor_disabled', 'factors_reset', 'recovery_used', 'recovery_codes_reissued', 'first_factor_privileged',
  'password_changed', 'setup_completed', 'setup_code_stopped',
  'admin_granted', 'admin_removed', 'account_enabled', 'account_disabled', 'signed_out_everywhere',
  'signing_key_rotated', 'signing_key_revoked'
));
