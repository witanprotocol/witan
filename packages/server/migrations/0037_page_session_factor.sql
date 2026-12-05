-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 6: what the server records about how a page session was established (REQ-SEC-027, REQ-SEC-026, Kai PI6, PI7, PI13). `second_factor_at`
-- (already there) is the start of the freshness window; it is set only by a verified TOTP code or passkey assertion, never by a password or a recovery code.
--   session_kind          'full' for a session established by a password and, where the account has a factor, a factor; 'recovery' for the limited session
--                         of Task 13 (the human page getter `getPageSession` never returns one)
--   factor_kind           the factor verified at sign-in; null for a password-only session (an account with no factor)
--   expires_at            an earlier end than the absolute 24 hours, used by the recovery session; null for a full session
--   password_long_enough  whether the verified password had at least 15 code points, recorded at sign-in, never taken from the client
alter table page_sessions
  add column session_kind text not null default 'full' check (session_kind in ('full', 'recovery')),
  add column factor_kind text check (factor_kind in ('totp', 'passkey', 'recovery_code')),
  add column expires_at timestamptz,
  add column password_long_enough boolean not null default false;

-- Down Migration
alter table page_sessions
  drop column password_long_enough,
  drop column expires_at,
  drop column factor_kind,
  drop column session_kind;
