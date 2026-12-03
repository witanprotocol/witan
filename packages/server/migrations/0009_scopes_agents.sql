-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Scopes, the agent registry and its grants (REQ-ITEM-010 to 014, REQ-PRIN-007 to 012, REQ-AUTHZ-010 to 016, REQ-CRYPT-124).

create table scopes (
  id text primary key,
  org_id text not null,
  kind text not null check (kind in ('private', 'group', 'org')),
  -- Set exactly for a private scope (the person handle of its only member, REQ-PRIN-008); unique.
  owner_handle text,
  -- Group and org scope names are confidential and sealed under the scope metadata key (REQ-CRYPT-124). A private scope's name is the
  -- fixed string `Private`, built at result time and never stored. Null on an org scope means the default `Organisation`.
  sealed_name bytea,
  created_at timestamptz not null default now(),
  check ((kind = 'private') = (owner_handle is not null)),
  check (kind <> 'private' or sealed_name is null),
  -- Lets item_versions carry the kind next to the id, so its checks (pending only in a private scope, and so on) can be written as checks.
  unique (id, kind)
);
create unique index scopes_one_org_scope on scopes (org_id) where kind = 'org';
create unique index scopes_one_private_per_owner on scopes (owner_handle) where owner_handle is not null;

-- Which directory groups make up a group scope. A scope with no mapped group has no members (REQ-PRIN-009).
create table scope_groups (
  scope_id text not null references scopes (id) on delete cascade,
  group_id uuid not null references groups (id) on delete cascade,
  primary key (scope_id, group_id)
);

create table scope_stewards (
  scope_id text not null references scopes (id) on delete cascade,
  person_id uuid not null references persons (id) on delete cascade,
  primary key (scope_id, person_id)
);

-- One entry per OAuth client that has redeemed an authorization code. Never created from an MCP request (REQ-PRIN-011).
create table agents (
  client_id text primary key,
  org_id text not null,
  registration text not null check (registration in ('pre_registered', 'client_id_metadata', 'dynamic')),
  auth_method text not null check (auth_method in ('none', 'private_key_jwt')),
  redirect_hosts text[] not null,
  level text not null check (level in ('A1', 'A2', 'A3', 'A4')),
  status text not null default 'new' check (status in ('new', 'approved', 'blocked')),
  first_seen_at timestamptz not null default now()
);

-- Human-only actions (approve and the like) cannot be stored at all (REQ-AUTHZ-013).
create table agent_grants (
  id uuid primary key default gen_random_uuid(),
  client_id text not null references agents (client_id) on delete cascade,
  selector text not null check (selector in ('private', 'scope', 'groups', 'org')),
  scope_id text references scopes (id) on delete cascade,
  actions text[] not null check (
    cardinality(actions) > 0
    and actions <@ array['read', 'write_private', 'propose', 'supersede', 'reject', 'delete']::text[]
  ),
  effect text not null check (effect in ('allow', 'deny')),
  check ((selector = 'scope') = (scope_id is not null))
);
create index agent_grants_client on agent_grants (client_id);

-- Existing installs get their org scope here. Migrations run before the keys are unlocked, so the name stays null (the default).
-- A throwaway minting function with the same shape as src/ids.ts (prefix + 26 Crockford base32 characters, 130 random bits); it is
-- removed again at the end, so the only ID minting that remains is the TypeScript one.
create function witan_migration_mint_id(prefix text) returns text language plpgsql volatile as $$
declare
  alphabet constant text := '0123456789abcdefghjkmnpqrstvwxyz';
  b bytea := gen_random_bytes(17);
  bits text := '';
  result text := '';
  i int;
begin
  for i in 0..16 loop bits := bits || get_byte(b, i)::bit(8)::text; end loop;
  for i in 0..25 loop result := result || substr(alphabet, substring(bits from i * 5 + 1 for 5)::bit(5)::int + 1, 1); end loop;
  return prefix || result;
end $$;

insert into scopes (id, org_id, kind) select witan_migration_mint_id('sc_'), org_id, 'org' from org on conflict do nothing;

drop function witan_migration_mint_id(text);

-- Down Migration
drop table agent_grants;
drop table agents;
drop table scope_stewards;
drop table scope_groups;
drop table scopes;
