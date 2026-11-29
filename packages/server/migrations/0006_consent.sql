-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- A consent nonce is shown with one authorization request, belongs to one page session and is used once.
create table oauth_consents (
  nonce_hash text primary key,
  page_session_id uuid not null references page_sessions (id) on delete cascade,
  -- sha256 over the request shown to the user (client, redirect URI, challenge, state, resource)
  request_hash text not null,
  expires_at timestamptz not null,
  used_at timestamptz
);
create index oauth_consents_expires on oauth_consents (expires_at);

-- Down Migration
drop table oauth_consents;
