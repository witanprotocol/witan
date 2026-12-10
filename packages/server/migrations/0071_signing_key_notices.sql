-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 (slice 3) Task 12: the notice to every admin of a signing key rotation or revocation (REQ-ADM-071, REQ-SEC-067), from the page or the local
-- operator's command. The revocation notice carries the revoked key ID. Column class (REQ-CRYPT-013): `key_id` is class M, a signing key ID that is also
-- public in the JWK Set while the key lived; it holds no name and no key material, and only these two kinds carry one.
alter table notices drop constraint notices_kind_check;
alter table notices add constraint notices_kind_check check (kind in (
  'password_reenabled', 'factor_bound', 'factor_removed', 'factor_disabled', 'factors_reset', 'recovery_used', 'recovery_codes_reissued', 'first_factor_privileged',
  'password_changed', 'setup_completed', 'setup_code_stopped',
  'admin_granted', 'admin_removed', 'account_enabled', 'account_disabled', 'signed_out_everywhere',
  'signing_key_rotated', 'signing_key_revoked'
));
alter table notices add column key_id text check (key_id is null or (kind in ('signing_key_rotated', 'signing_key_revoked') and length(key_id) <= 64));

-- Down Migration
delete from notices where kind in ('signing_key_rotated', 'signing_key_revoked');
alter table notices drop column key_id;
alter table notices drop constraint notices_kind_check;
alter table notices add constraint notices_kind_check check (kind in (
  'password_reenabled', 'factor_bound', 'factor_removed', 'factor_disabled', 'factors_reset', 'recovery_used', 'recovery_codes_reissued', 'first_factor_privileged',
  'password_changed', 'setup_completed', 'setup_code_stopped',
  'admin_granted', 'admin_removed', 'account_enabled', 'account_disabled', 'signed_out_everywhere'
));
