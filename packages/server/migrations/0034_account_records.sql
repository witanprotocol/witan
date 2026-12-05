-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 2: the sealed person record (REQ-CRYPT-111 item 1). One row per person holds the built-in account record as one sealed unit (class S):
-- the TOTP secrets, WebAuthn credentials, the WebAuthn user ID and the recovery code hashes. Nothing else in the database holds a factor secret.
-- Column classes (REQ-CRYPT-013): person_handle M, person_key_version M, generation M, sealed S, updated_at M.
-- The generation is also inside the sealed plaintext; the two are compared on every open (a mismatch fails closed). It is the number the 2c floor of
-- OI-28 will compare, so 2c needs no format change.
create table account_records (
  person_handle text primary key references persons (person_handle),
  person_key_version int not null check (person_key_version >= 1),
  generation bigint not null check (generation >= 1),
  sealed bytea not null,
  updated_at timestamptz not null default now()
);

-- The app role: select, insert and update, no delete (a record is removed only by an erasure, which is not a witan_app path). Forced row-level
-- security: a statement sees or writes only the row of the account named in `witan.account`, a transaction-local setting that only the account code
-- sets, on its own transaction, never a tool and never a request setting.
grant select, insert, update on account_records to witan_app;
alter table account_records enable row level security;
alter table account_records force row level security;
create policy account_records_app_select on account_records for select to witan_app using (person_handle = current_setting('witan.account', true));
create policy account_records_app_insert on account_records for insert to witan_app with check (person_handle = current_setting('witan.account', true));
create policy account_records_app_update on account_records for update to witan_app
  using (person_handle = current_setting('witan.account', true)) with check (person_handle = current_setting('witan.account', true));

-- Down Migration
drop table account_records;
