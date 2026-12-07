-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The keyring's half of the sealed built-in directory (BP-33, slice 2c): the lookup entries that find an account by its name at sign-in
-- (REQ-CRYPT-111 item 2), the record generation floors (REQ-CRYPT-128) and the sealed directory marker (REQ-CRYPT-129 item 7).
-- Column classes (REQ-CRYPT-013): every column here is class M. A MAC is useless without the lookup key, a person handle is an opaque ID, a
-- floor is a counter and a timestamp is a time. None holds an account name, a hash or a key.

-- One entry per built-in account name: HMAC-SHA-256 under the lookup key over the key form of the name, mapping to the person handle only. The
-- primary key on the MAC is the uniqueness rule for account names (REQ-PRIN-027 item 4). The serving role may insert (account creation), read
-- (sign-in) and delete (the orphan sweep), never update.
create table builtin_lookup (
  mac bytea primary key check (octet_length(mac) = 32),   -- class M
  person_handle text not null,                            -- class M
  created_at timestamptz not null default now()           -- class M; the orphan sweep compares it on this database's clock
);

-- The lowest generation of a person's sealed record that may still be accepted (REQ-CRYPT-128). One row per person. The serving role reads it and
-- can only raise it, through the definer function below: no insert, update or delete.
create table record_floors (
  person_handle text primary key,                         -- class M
  floor bigint not null check (floor >= 0)                -- class M
);

-- Present once the directory is sealed (REQ-CRYPT-129 item 7). Written by first-run setup with the org key and by the upgrade after its storage
-- rewrite, never by the serving role, which can neither create nor remove it.
create table sealed_directory_marker (
  singleton boolean primary key default true check (singleton),  -- class M
  created_at timestamptz not null default now()                  -- class M
);

-- The only way the serving role moves a floor: up. A missing floor is created. `greatest` makes concurrent raises end at the highest value and
-- never lower one. The search path is pinned, so a temporary table of the caller cannot stand in for the real one.
create function public.witan_record_floor_raise(p_handle text, p_generation bigint)
returns bigint
language plpgsql
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  result bigint;
begin
  insert into public.record_floors as f (person_handle, floor) values (p_handle, p_generation)
  on conflict (person_handle) do update set floor = greatest(f.floor, excluded.floor)
  returning f.floor into result;
  return result;
end;
$$;

revoke all on function public.witan_record_floor_raise(text, bigint) from public;

-- The app role's grants, exact (the catalog tests pin them). The rebuild's keyring role holds nothing here.
grant select, insert, delete on builtin_lookup to witan_app;
grant select on record_floors, sealed_directory_marker to witan_app;
grant execute on function public.witan_record_floor_raise(text, bigint) to witan_app;

-- Down Migration
drop function public.witan_record_floor_raise(text, bigint);
drop table sealed_directory_marker;
drop table record_floors;
drop table builtin_lookup;
