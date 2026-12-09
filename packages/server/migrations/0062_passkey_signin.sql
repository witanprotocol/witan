-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Slice 2d Task 5: the owner of a passkey sign-in challenge (REQ-SEC-074 item 2, REQ-SEC-075 item 3). Before a session exists and with no account name,
-- a challenge is bound to a `passkey_signins` row, kept apart from a password sign-in attempt by the owner column; the purpose stays `signin`. The row
-- holds no person handle. `source` holds the value `source_guard.source` holds (an HMAC of the client address under the lookup key), with the class
-- migration 0035 gives it; every other column is class M (REQ-CRYPT-013): a token hash, the place to go afterwards, counters and times.
create table passkey_signins (
  id uuid primary key default gen_random_uuid(),
  token_hash text not null unique,
  source text not null,
  return_to text not null,
  created_at timestamptz not null,
  expires_at timestamptz not null,
  used_at timestamptz,
  -- Set by the one verify that claims the owner before any lookup (Kai I1, REQ-CRYPT-111 item 5); the assertion runs only on a claimed owner.
  claimed_at timestamptz,
  assertion_failures int not null default 0,
  assertion_wait_until timestamptz
);
create index passkey_signins_expiry on passkey_signins (expires_at);
create index passkey_signins_source on passkey_signins (source, expires_at);
grant select, insert, update, delete on passkey_signins to witan_app;

alter table webauthn_challenges add column passkey_signin_id uuid references passkey_signins (id) on delete cascade; -- class M
alter table webauthn_challenges drop constraint webauthn_challenges_check;
-- Exactly one owner: a page session, a password sign-in attempt or a passkey sign-in.
alter table webauthn_challenges add constraint webauthn_challenges_one_owner check (num_nonnulls(session_id, attempt_id, passkey_signin_id) = 1);
create index webauthn_challenges_passkey_signin on webauthn_challenges (passkey_signin_id);

-- Down Migration
delete from webauthn_challenges where passkey_signin_id is not null;
alter table webauthn_challenges drop constraint webauthn_challenges_one_owner;
alter table webauthn_challenges drop column passkey_signin_id;
alter table webauthn_challenges add constraint webauthn_challenges_check check ((session_id is null) <> (attempt_id is null));
drop table passkey_signins;
