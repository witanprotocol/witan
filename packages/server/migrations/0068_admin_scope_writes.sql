-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 (slice 3) Task 10 (#277 item 7): the app role's writes of the scope and group screens, each only inside an admin action. `runAdminAction` sets
-- `witan.admin_action` on its transaction after the form, role and freshness checks; a write of these rows by the app role outside it is refused by the
-- guard triggers below (triggers, not row policies: the tables stay readable to the app role without a policy that is literally `true`).
-- `scope_groups` and `scope_stewards` gain `insert, delete` (stewards: from 0067); `scopes` gains `update` of its sealed name, its sealed description and
-- its generation, and the insert of a group scope; never `delete` (REQ-ADM-030: no scope deletion). `groups` and `group_members` already carry every
-- right the actions need (0011). Column classes (REQ-CRYPT-013): `scopes.sealed_description` is class S, sealed as `scope/1` with `field` `description`
-- under the scope metadata key (REQ-CRYPT-124); the ids of `scope_groups` and `scope_stewards` are class M.
alter table scopes add column sealed_description bytea;
alter table scopes add constraint scopes_description_group check (kind = 'group' or sealed_description is null);
comment on column scopes.sealed_description is 'class S: a group scope description sealed as scope/1 field description under the scope metadata key (REQ-CRYPT-124)';

grant insert, delete on scope_groups to witan_app;
grant update (sealed_name, sealed_description, generation) on scopes to witan_app;

create function witan_admin_action_guard() returns trigger language plpgsql as $$
begin
  if current_user = 'witan_app' and current_setting('witan.admin_action', true) is distinct from '1' then
    raise exception 'witan_app may change % only in an admin action', tg_table_name;
  end if;
  return case when tg_op = 'DELETE' then old else new end;
end $$;
create trigger scope_groups_admin_guard before insert or update or delete on scope_groups for each row execute function witan_admin_action_guard();
create trigger scope_stewards_admin_guard before insert or update or delete on scope_stewards for each row execute function witan_admin_action_guard();
create trigger scopes_admin_guard before update on scopes for each row execute function witan_admin_action_guard();

-- The app role creates the signed-in person's own private scope, as before, and inside an admin action a group scope or the private scope of the account
-- the action creates (`account.create`, Task 7): without this branch an account creation failed on a pooled connection where an earlier request had
-- set `witan.person`. The private-scope test is kept as it was (an unset `witan.person` still lets a private scope through; see BP-39 builder notes).
create or replace function scopes_app_insert_guard() returns trigger language plpgsql as $$
begin
  if current_user = 'witan_app'
     and not (new.kind = 'private' and new.owner_handle = current_setting('witan.person', true))
     and not (new.kind in ('group', 'private') and current_setting('witan.admin_action', true) is not distinct from '1') then
    raise exception 'witan_app may create only the private scope of the signed-in person, or a group scope in an admin action';
  end if;
  return new;
end $$;

-- The pending versions of each given scope, for the admin page's "no effective steward" marker (REQ-WRT-050, REQ-AUTHZ-031 exception 1): counts only,
-- read as the owner because the app role sees no one else's pending version; a version that waits on a declassification is not counted.
create function witan_pending_counts(ids text[]) returns table (scope_id text, pending int)
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select v.target_scope_id, count(*)::int
    from public.item_versions v
   where v.status = 'pending' and v.target_scope_id = any (ids)
     and not exists (select 1 from public.declassifications d where d.proposal_version_id = v.id and d.state = 'required')
   group by v.target_scope_id
$$;
revoke all on function witan_pending_counts(text[]) from public;
grant execute on function witan_pending_counts(text[]) to witan_app;

-- Down Migration
drop function witan_pending_counts(text[]);
create or replace function scopes_app_insert_guard() returns trigger language plpgsql as $$
begin
  if current_user = 'witan_app' and not (new.kind = 'private' and new.owner_handle = current_setting('witan.person', true)) then
    raise exception 'witan_app may create only the private scope of the signed-in person';
  end if;
  return new;
end $$;
drop trigger scopes_admin_guard on scopes;
drop trigger scope_stewards_admin_guard on scope_stewards;
drop trigger scope_groups_admin_guard on scope_groups;
drop function witan_admin_action_guard();
revoke update (sealed_name, sealed_description, generation) on scopes from witan_app;
revoke insert, delete on scope_groups from witan_app;
alter table scopes drop constraint scopes_description_group;
alter table scopes drop column sealed_description;
