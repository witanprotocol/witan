-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
create table persons (
  id uuid primary key default gen_random_uuid(),
  -- 128 random bits, base32. Never derived from username or email (REQ-PRIN-003).
  person_handle text not null unique,
  created_at timestamptz not null default now()
);

create table users (
  person_id uuid primary key references persons (id) on delete cascade,
  username text not null,
  password_hash text not null,
  status text not null default 'active' check (status in ('active', 'disabled')),
  is_admin boolean not null default false,
  created_at timestamptz not null default now()
);
create unique index users_username_lower on users (lower(username));

create table groups (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  created_at timestamptz not null default now()
);

create table group_members (
  group_id uuid not null references groups (id) on delete cascade,
  person_id uuid not null references persons (id) on delete cascade,
  primary key (group_id, person_id)
);

-- Down Migration
drop table group_members;
drop table groups;
drop table users;
drop table persons;
