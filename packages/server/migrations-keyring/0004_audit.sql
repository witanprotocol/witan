-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The audit log's keyring half (BP-27, REQ-AUD-025, 031, 032, REQ-CRYPT-071). Class M columns only (REQ-CRYPT-013): epochs, an org ID, positions,
-- and MAC or tag bytes that are useless without the org key.

-- The audit key epochs (REQ-AUD-031): epoch 1 is written by the owner in the transaction that creates the org key. No migration writes epoch data.
create table audit_epochs (
  epoch int primary key check (epoch >= 1),
  org_key_version int not null,
  created_at timestamptz not null default now()
);

-- The start marker (REQ-AUD-025): the org ID and a tag under the audit MAC subkey of epoch 1. Written with the org key, replaced by the floor.
create table audit_start_marker (
  singleton boolean primary key default true check (singleton),
  org_id text not null,
  tag bytea not null check (octet_length(tag) = 32),
  created_at timestamptz not null default now()
);

-- The chain floor (REQ-AUD-032): the seq and MAC of a record the log is known to contain, and its tag. One row. The serving role cannot write it.
create table audit_chain_floor (
  singleton boolean primary key default true check (singleton),
  org_id text not null,
  epoch int not null,
  seq bigint not null check (seq >= 1),
  mac bytea not null check (octet_length(mac) = 32),
  tag bytea not null check (octet_length(tag) = 32),
  raised_at timestamptz not null
);

-- The only way the serving role moves the floor: up. It never inserts (a missing floor raises), it compares seq only (it holds no key, so a
-- wrong tag is found by verification and by the check before every append), and it pins its search path so a temporary table of the caller
-- cannot stand in for the real one.
create function public.witan_audit_raise_floor(p_epoch int, p_seq bigint, p_mac bytea, p_tag bytea)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  moved int;
begin
  update public.audit_chain_floor
     set epoch = p_epoch, seq = p_seq, mac = p_mac, tag = p_tag, raised_at = pg_catalog.now()
   where singleton and seq < p_seq;
  get diagnostics moved = row_count;
  if moved = 1 then
    return true;
  end if;
  if not exists (select 1 from public.audit_chain_floor) then
    raise exception 'no chain floor' using errcode = 'P0001';
  end if;
  return false;
end;
$$;

revoke all on function public.witan_audit_raise_floor(int, bigint, bytea, bytea) from public;

-- The app role's grants, exact (the catalog tests pin them): read the three tables, call the function, nothing else. The rebuild's keyring role holds nothing here.
grant select on audit_epochs, audit_start_marker, audit_chain_floor to witan_app;
grant execute on function public.witan_audit_raise_floor(int, bigint, bytea, bytea) to witan_app;

-- Down Migration
drop function public.witan_audit_raise_floor(int, bigint, bytea, bytea);
drop table audit_chain_floor;
drop table audit_start_marker;
drop table audit_epochs;
