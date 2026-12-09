-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Slice 2d (BP-57): passkey sign-in without an account name. Credential entries (`witan/v1/builtin-cred`, REQ-CRYPT-111 item 2) live in builtin_lookup
-- beside the name entries, so this migration adds no entry table. It adds the record that the start-time step which adds the entries of credentials
-- bound before 2d has completed (REQ-CRYPT-111 item 2, "Credentials bound before passkey sign-in"; REQ-CRYPT-129).
-- Column classes (REQ-CRYPT-013): every column here is class M. A flag and a time.

-- Present once the start-time step has added an entry for every credential the opened records hold. Written and read only by the owner role that the
-- directory gate uses at start (REQ-CRYPT-129); the serving role holds no privilege on it, so it can neither create nor remove it (#280 item 2).
create table credential_entries_ready (
  singleton boolean primary key default true check (singleton),  -- class M
  created_at timestamptz not null default now()                  -- class M
);

-- No grant: witan_app and witan_keyring_indexer hold nothing on credential_entries_ready (the catalog tests pin it).

-- Down Migration
-- Credential entries left in builtin_lookup are harmless to a 2c server, which never looks them up, and its restore deletes them.
drop table credential_entries_ready;
