-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The keyring (REQ-CRYPT-010, 011): a separate database, backed up and deleted on its own. Every key here is wrapped; no key
-- material is stored in the clear. Class M columns only for filtering and joins.

-- The org key, wrapped by the KEK, with its key-check value (REQ-CRYPT-033). One record per org key version.
create table org_keys (
  version int primary key check (version >= 1),
  org_id text not null,
  kek_id text not null,
  kek_version int not null,
  wrapped bytea not null,
  kcv bytea not null,
  created_at timestamptz not null default now()
);

-- Shared key epochs. The shared key itself is derived from the org key; this table registers the epochs and counts wraps (REQ-CRYPT-023).
create table shared_epochs (
  epoch int primary key check (epoch >= 1),
  org_key_version int not null,
  wrap_count bigint not null default 0,
  created_at timestamptz not null default now()
);

-- One random person key per user, wrapped by the person key-wrapping key.
create table person_keys (
  person_handle text not null,
  version int not null check (version >= 1),
  wrapped bytea not null,
  org_key_version int not null,
  wrap_count bigint not null default 0,
  created_at timestamptz not null default now(),
  primary key (person_handle, version)
);

-- Item data keys, one per item version, wrapped under the writer's person wrapping subkey or a shared epoch. Keyed by (dek_id, wrap_kind)
-- so the 2b approval can add the shared wrap, commit the item, then remove the person wrap. `key_ref` is the person key version or the
-- epoch, itself bound in the AAD. `aad_layout` is the layout the wrap was sealed under; the opener accepts only layouts fixed in code.
create table item_data_keys (
  dek_id text not null,
  wrap_kind text not null check (wrap_kind in ('person', 'shared')),
  wrapped bytea not null,
  key_ref int not null,
  aad_layout smallint not null,
  created_at timestamptz not null default now(),
  primary key (dek_id, wrap_kind)
);

-- The brain token signing key: public part in the clear, private part sealed (REQ-CRYPT-123).
create table signing_keys (
  kid text primary key,
  alg text not null,
  public_jwk jsonb not null,
  sealed_private bytea,
  org_key_version int not null,
  state text not null check (state in ('current', 'retired', 'destroyed')),
  created_at timestamptz not null default now(),
  retired_at timestamptz,
  private_destroyed_at timestamptz
);

-- The key lifecycle log (REQ-CRYPT-044, 072): key IDs, kinds and counts, never key material, never an item data key wrap or read.
create table key_log (
  id bigint generated always as identity primary key,
  at timestamptz not null,
  event text not null,
  key_id text,
  kek_id text,
  org_id text,
  trigger text,
  reason text,
  count int,
  detail jsonb
);

-- Roles. Created here without a login so the grants below can name them; the deployment gives them logins (compose, the test helper).
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'witan_app') then create role witan_app nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'witan_keyring_indexer') then create role witan_keyring_indexer nologin; end if;
end $$;

-- The app role's grants, exact (a catalog test pins them). key_log is insert-only: no select, update or delete for any role here.
grant select on org_keys, shared_epochs, person_keys, item_data_keys, signing_keys to witan_app;
grant insert on person_keys, item_data_keys, signing_keys, key_log to witan_app;
grant update (wrap_count) on person_keys, shared_epochs to witan_app;
grant delete on item_data_keys to witan_app;
grant update (state, sealed_private, retired_at, private_destroyed_at) on signing_keys to witan_app;

-- The projection rebuild's keyring role (Task 6): read the wrapped data keys and what unwraps them, and log.
grant select on item_data_keys, person_keys, shared_epochs to witan_keyring_indexer;
grant insert on key_log to witan_keyring_indexer;

-- Down Migration
drop table key_log;
drop table signing_keys;
drop table item_data_keys;
drop table person_keys;
drop table shared_epochs;
drop table org_keys;
