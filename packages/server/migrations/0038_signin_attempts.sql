-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 6: the step between a correct password and the second factor (REQ-SEC-015, Kai PN6, Cass PI9). A page session is created only after the
-- factor passes; until then there is this row and an unguessable cookie. Only the SHA-256 of the 256-bit cookie token is stored. The row is bound to the
-- account handle and to the place to go afterwards (a validated same-origin path held here, never carried in the form), lasts 5 minutes and works once.
-- Class M (REQ-CRYPT-013): a handle, a hash, a path, a flag and times; no name, secret or address.
create table signin_attempts (
  id uuid primary key default gen_random_uuid(),
  token_hash text not null unique,
  person_handle text not null references persons (person_handle),
  return_to text not null,
  password_long_enough boolean not null,
  created_at timestamptz not null,
  expires_at timestamptz not null,
  used_at timestamptz
);
create index signin_attempts_expiry on signin_attempts (expires_at);
grant select, insert, update, delete on signin_attempts to witan_app;

-- Down Migration
drop table signin_attempts;
