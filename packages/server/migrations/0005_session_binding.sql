-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Slice 1 is unreleased, so existing OAuth state is dropped rather than migrated.
truncate oauth_refresh_tokens, oauth_codes, oauth_sessions cascade;

-- The token `sid` is a random secret held by the client; only its SHA-256 is stored (REQ-SEC-015).
-- The row id is internal. The family ends at the originating sign-in's absolute limit (expires_at).
alter table oauth_sessions
  add column sid_hash text not null unique,
  add column expires_at timestamptz not null,
  add column auth_method text not null default 'none';

-- A code is bound to the page session that approved it and to the client's authentication method.
alter table oauth_codes
  add column page_session_id uuid not null references page_sessions (id) on delete cascade,
  add column auth_method text not null default 'none';

-- Down Migration
alter table oauth_codes drop column auth_method, drop column page_session_id;
alter table oauth_sessions drop column auth_method, drop column expires_at, drop column sid_hash;
