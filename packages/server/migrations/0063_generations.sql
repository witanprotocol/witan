-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 (slice 3) Task 2: the generation of each object an admin form is bound to (REQ-SEC-049): the account's class M state (`users`), a group, a scope and
-- an agent registry entry. Every change REQ-SEC-049 names raises it, by trigger, so no writer can forget it (plan open question 7): a change of the listed
-- columns of the row itself, and any insert, update or delete of its child rows (members, mappings, stewards, grants). Bookkeeping columns (times of
-- first use and the like) do not raise it. The triggers run with the rights of the writer (no `security definer`); every writer of a child row may already
-- update its parent's `generation`. A child trigger updates the parent row, which every path has locked earlier in the lock order (`src/db/lock-order.ts`).
-- Column classes (REQ-CRYPT-013): `generation` is M on every table. No column here is class S, so nothing of class S can reach `pg_statistic`.
alter table users add column generation bigint not null default 1;
alter table groups add column generation bigint not null default 1;
alter table scopes add column generation bigint not null default 1;
alter table agents add column generation bigint not null default 1;

create function witan_bump_generation() returns trigger language plpgsql as $$
begin
  new.generation := old.generation + 1;
  return new;
end
$$;

create trigger users_generation before update of status, is_admin on users for each row
  when (old.status is distinct from new.status or old.is_admin is distinct from new.is_admin) execute function witan_bump_generation();
create trigger groups_generation before update of sealed_name on groups for each row
  when (old.sealed_name is distinct from new.sealed_name) execute function witan_bump_generation();
create trigger scopes_generation before update of sealed_name on scopes for each row
  when (old.sealed_name is distinct from new.sealed_name) execute function witan_bump_generation();
create trigger agents_generation before update of status, auth_method, redirect_hosts, level, registration on agents for each row
  when (old.status is distinct from new.status or old.auth_method is distinct from new.auth_method or old.redirect_hosts is distinct from new.redirect_hosts
        or old.level is distinct from new.level or old.registration is distinct from new.registration)
  execute function witan_bump_generation();

create function witan_bump_parent_generation() returns trigger language plpgsql as $$
declare
  parent text := tg_argv[0];
  o jsonb := case when tg_op in ('UPDATE', 'DELETE') then to_jsonb(old) end;
  n jsonb := case when tg_op in ('INSERT', 'UPDATE') then to_jsonb(new) end;
begin
  if parent = 'groups' then
    update groups set generation = generation + 1 where id in ((o ->> 'group_id')::uuid, (n ->> 'group_id')::uuid);
  elsif parent = 'scopes' then
    update scopes set generation = generation + 1 where id in (o ->> 'scope_id', n ->> 'scope_id');
  elsif parent = 'agents' then
    update agents set generation = generation + 1 where client_id in (o ->> 'client_id', n ->> 'client_id');
  else
    raise exception 'unknown parent %', parent;
  end if;
  return null;
end
$$;

create trigger group_members_generation after insert or update or delete on group_members for each row execute function witan_bump_parent_generation('groups');
create trigger scope_groups_generation after insert or update or delete on scope_groups for each row execute function witan_bump_parent_generation('scopes');
create trigger scope_stewards_generation after insert or update or delete on scope_stewards for each row execute function witan_bump_parent_generation('scopes');
create trigger agent_grants_generation after insert or update or delete on agent_grants for each row execute function witan_bump_parent_generation('agents');

-- Down Migration
drop trigger agent_grants_generation on agent_grants;
drop trigger scope_stewards_generation on scope_stewards;
drop trigger scope_groups_generation on scope_groups;
drop trigger group_members_generation on group_members;
drop function witan_bump_parent_generation();
drop trigger agents_generation on agents;
drop trigger scopes_generation on scopes;
drop trigger groups_generation on groups;
drop trigger users_generation on users;
drop function witan_bump_generation();
alter table agents drop column generation;
alter table scopes drop column generation;
alter table groups drop column generation;
alter table users drop column generation;
