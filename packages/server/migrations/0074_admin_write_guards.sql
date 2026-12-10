-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 r1 item 14 (decision #290(1), Kai I1): the guard of 0069 extended to every table whose only release writers are admin actions, so the serving role's
-- write of these rows outside `runAdminAction` (which sets `witan.admin_action`) is refused, as for the scope tables. The registry reset of REQ-PRIN-022
-- (src/agents/registry.ts) removes an agent's grants and snapshots them outside an admin action: it sets `witan.agent_reset` on its own transaction, which
-- lets through only those two writes. The owner (setup, upgrade, restore, the test build's seam) is not guarded, as before.
--   agent_grants               delete (insert and update are guarded since 0070)
--   agent_grants_before_reset  insert
--   users                      insert, and an update that changes `is_admin` or `status`
--   groups, group_members      insert, update, delete
--   agents                     a status set to `approved`, by an insert or an update (a new entry and a reset write `new`; a block is not guarded)

create function witan_admin_or_reset_guard() returns trigger language plpgsql as $$
begin
  if current_user = 'witan_app' and current_setting('witan.admin_action', true) is distinct from '1' and current_setting('witan.agent_reset', true) is distinct from '1' then
    raise exception 'witan_app may change % only in an admin action or a registry reset', tg_table_name;
  end if;
  return case when tg_op = 'DELETE' then old else new end;
end $$;

create function witan_users_admin_guard() returns trigger language plpgsql as $$
begin
  if current_user = 'witan_app' and current_setting('witan.admin_action', true) is distinct from '1'
     and (tg_op = 'INSERT' or new.is_admin is distinct from old.is_admin or new.status is distinct from old.status) then
    raise exception 'witan_app may change users only in an admin action';
  end if;
  return new;
end $$;

create function witan_agents_approve_guard() returns trigger language plpgsql as $$
begin
  if current_user = 'witan_app' and current_setting('witan.admin_action', true) is distinct from '1'
     and new.status = 'approved' and (tg_op = 'INSERT' or old.status is distinct from 'approved') then
    raise exception 'witan_app may approve an agent only in an admin action';
  end if;
  return new;
end $$;

create trigger agent_grants_delete_guard before delete on agent_grants for each row execute function witan_admin_or_reset_guard();
create trigger agent_grants_before_reset_guard before insert on agent_grants_before_reset for each row execute function witan_admin_or_reset_guard();
create trigger users_admin_guard before insert or update on users for each row execute function witan_users_admin_guard();
create trigger groups_admin_guard before insert or update or delete on groups for each row execute function witan_admin_action_guard();
create trigger group_members_admin_guard before insert or update or delete on group_members for each row execute function witan_admin_action_guard();
create trigger agents_approve_guard before insert or update on agents for each row execute function witan_agents_approve_guard();

-- Down Migration
drop trigger agents_approve_guard on agents;
drop trigger group_members_admin_guard on group_members;
drop trigger groups_admin_guard on groups;
drop trigger users_admin_guard on users;
drop trigger agent_grants_before_reset_guard on agent_grants_before_reset;
drop trigger agent_grants_delete_guard on agent_grants;
drop function witan_agents_approve_guard();
drop function witan_users_admin_guard();
drop function witan_admin_or_reset_guard();
