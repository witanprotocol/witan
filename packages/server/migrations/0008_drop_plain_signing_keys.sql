-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Slice 1 stored the OAuth signing private key as plain JSON in this table. Such a key has existed at rest in the clear, so it is treated
-- as exposed and is destroyed, not sealed (REQ-CRYPT-123 item 3, ruling #135). The server generates a new ES256 key, sealed in the keyring,
-- on its first start without a current signing key. Access tokens signed before the upgrade then fail with 401 (unknown kid); refresh
-- tokens keep working. Only a count is kept, so that first start can write the "destroyed by migration 0008" entry to the key log.
create table signing_key_upgrade_note as
  select count(*)::int as destroyed_count from oauth_signing_keys;

drop table oauth_signing_keys;

-- Down Migration
-- The destroyed keys cannot come back; the table is recreated empty.
create table oauth_signing_keys (
  kid text primary key,
  public_jwk jsonb not null,
  private_jwk jsonb not null,
  created_at timestamptz not null default now()
);
drop table signing_key_upgrade_note;
