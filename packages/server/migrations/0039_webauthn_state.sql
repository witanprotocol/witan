-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 7: passkey ceremonies (REQ-SEC-074, REQ-CRYPT-111 item 7). Both tables are class M (REQ-CRYPT-013): hashes, enums, counters and times, never a
-- credential ID, a public key or a challenge. The credential itself is held only in the sealed person record.
--
-- webauthn_challenges: a challenge of 128 or more random bits, stored as its SHA-256, bound to exactly one purpose and to exactly one page session (step-up,
-- registration) or one sign-in attempt (sign-in), valid for five minutes and usable once, whether or not the assertion verified.
create table webauthn_challenges (
  id uuid primary key default gen_random_uuid(),
  challenge_hash text not null unique,
  purpose text not null check (purpose in ('signin', 'stepup', 'register')),
  session_id uuid references page_sessions (id) on delete cascade,
  attempt_id uuid references signin_attempts (id) on delete cascade,
  created_at timestamptz not null,
  expires_at timestamptz not null,
  used_at timestamptz,
  check ((session_id is null) <> (attempt_id is null))
);

-- passkey_state: the signature counter and flags of one credential, keyed by the random reference the sealed record holds (REQ-SEC-074 item 7). It is not
-- inside the record so that a sign-in does not rewrite the sealed value.
create table passkey_state (
  credential_ref text primary key,
  person_handle text not null references persons (person_handle),
  sign_count bigint not null default 0,
  flags int not null default 0,
  last_used timestamptz
);
create index passkey_state_person on passkey_state (person_handle);

-- Assertion failures are rate limited per page session or sign-in attempt (the owner of the challenge) and, through source_guard, per source. They never
-- count towards any disable (REQ-SEC-075 item 3, TC-AUTH-039 e).
alter table page_sessions add column assertion_failures int not null default 0, add column assertion_wait_until timestamptz;
alter table signin_attempts add column assertion_failures int not null default 0, add column assertion_wait_until timestamptz;

grant select, insert, update, delete on webauthn_challenges, passkey_state to witan_app;

-- Down Migration
alter table signin_attempts drop column assertion_wait_until, drop column assertion_failures;
alter table page_sessions drop column assertion_wait_until, drop column assertion_failures;
drop table passkey_state;
drop table webauthn_challenges;
