-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-33 (slice 2c) Task 9: the password length decision comes from the sealed record (`passwordLong`), never from a session or an attempt (REQ-SEC-063,
-- REQ-SEC-080 items 3 to 5), and the sign-in attempt carries the password epoch it verified at (REQ-SEC-081 item 5). Class M columns after this migration:
-- signin_attempts.password_epoch (M, null for a row made before epochs, which answers as a wrong password); page_sessions.password_unheld (M: whether a
-- factor verified in the session was outside its password hold at the time, only ever goes to true). There is no page_sessions.password_epoch: a session
-- compared with the record's epoch would end the very session that made a password change, which REQ-SEC-081 item 5 keeps.
alter table signin_attempts add column password_epoch int;
alter table signin_attempts drop column password_long_enough;
alter table page_sessions drop column password_long_enough;
alter table page_sessions rename column factor_unheld to password_unheld;
comment on column signin_attempts.password_epoch is 'class M: the password epoch of the sealed record at the time the password was verified; null answers as a wrong password';
comment on column page_sessions.password_unheld is 'class M: a factor verified in this session was not under a password hold at the time (REQ-SEC-080 item 4); only ever goes to true';

-- The notice of a password change (REQ-SEC-076 item 3, REQ-SEC-081 item 7): an enum value, class M like the others of the table.
alter table notices drop constraint notices_kind_check;
alter table notices add constraint notices_kind_check check (kind in (
  'password_reenabled', 'factor_bound', 'factor_removed', 'factor_disabled', 'factors_reset', 'recovery_used', 'recovery_codes_reissued', 'first_factor_privileged',
  'password_changed'
));

-- Down Migration
delete from notices where kind = 'password_changed';
alter table notices drop constraint notices_kind_check;
alter table notices add constraint notices_kind_check check (kind in (
  'password_reenabled', 'factor_bound', 'factor_removed', 'factor_disabled', 'factors_reset', 'recovery_used', 'recovery_codes_reissued', 'first_factor_privileged'
));
alter table page_sessions rename column password_unheld to factor_unheld;
alter table page_sessions add column password_long_enough boolean not null default false;
alter table signin_attempts add column password_long_enough boolean not null default false;
alter table signin_attempts drop column password_epoch;
