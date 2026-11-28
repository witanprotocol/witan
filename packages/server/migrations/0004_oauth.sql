-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- ES256 signing keys for access tokens. Slice 1 stores the private JWK as plain JSON;
-- sealing it with the key provider is part of the encryption slice (Cass to review).
create table oauth_signing_keys (
  kid text primary key,
  public_jwk jsonb not null,
  private_jwk jsonb not null,
  created_at timestamptz not null default now()
);

-- Pre-registered clients (public clients; redirect URIs matched exactly).
create table oauth_clients (
  client_id text primary key,
  client_name text not null,
  redirect_uris text[] not null,
  created_at timestamptz not null default now()
);

-- One row per OAuth session family: the "sid" of access tokens. Revoking it kills every
-- refresh token and every access token of the family (REQ-SEC-015, 016).
create table oauth_sessions (
  id uuid primary key default gen_random_uuid(),
  person_id uuid not null references persons (id) on delete cascade,
  client_id text not null,
  created_at timestamptz not null,
  revoked_at timestamptz
);
create index oauth_sessions_person on oauth_sessions (person_id);

-- Authorization codes, stored only as a hash (REQ-SEC-015).
create table oauth_codes (
  code_hash text primary key,
  person_id uuid not null references persons (id) on delete cascade,
  client_id text not null,
  redirect_uri text not null,
  code_challenge text not null,
  resource text not null,
  expires_at timestamptz not null,
  used_at timestamptz,
  family_id uuid references oauth_sessions (id) on delete cascade
);

-- Refresh tokens, stored only as a hash. used_at marks a rotated token; presenting it again is reuse.
create table oauth_refresh_tokens (
  token_hash text primary key,
  family_id uuid not null references oauth_sessions (id) on delete cascade,
  created_at timestamptz not null,
  used_at timestamptz
);
create index oauth_refresh_family on oauth_refresh_tokens (family_id);

-- Down Migration
drop table oauth_refresh_tokens;
drop table oauth_codes;
drop table oauth_sessions;
drop table oauth_clients;
drop table oauth_signing_keys;
