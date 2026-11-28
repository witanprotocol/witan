-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
create table page_sessions (
  id uuid primary key default gen_random_uuid(),
  -- sha256 of the cookie token; the token itself is never stored.
  token_hash text not null unique,
  person_id uuid not null references persons (id) on delete cascade,
  created_at timestamptz not null,
  second_factor_at timestamptz,
  revoked_at timestamptz
);
create index page_sessions_person on page_sessions (person_id);

-- Down Migration
drop table page_sessions;
