-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 r2 item 12 (Kai N1): the status a blocked entry returns to is an approval as well. Outside an admin action the serving role may not set it to
-- `approved` (an unblock would then approve an entry that never went through the approval page); the block that sets it runs in an admin action, and
-- the test build's seam runs as the owner.
create or replace function witan_agents_approve_guard() returns trigger language plpgsql as $$
begin
  if current_user = 'witan_app' and current_setting('witan.admin_action', true) is distinct from '1'
     and ((new.status = 'approved' and (tg_op = 'INSERT' or old.status is distinct from 'approved'))
          or (new.return_status = 'approved' and (tg_op = 'INSERT' or old.return_status is distinct from 'approved'))) then
    raise exception 'witan_app may approve an agent only in an admin action';
  end if;
  return new;
end $$;

-- Down Migration
create or replace function witan_agents_approve_guard() returns trigger language plpgsql as $$
begin
  if current_user = 'witan_app' and current_setting('witan.admin_action', true) is distinct from '1'
     and new.status = 'approved' and (tg_op = 'INSERT' or old.status is distinct from 'approved') then
    raise exception 'witan_app may approve an agent only in an admin action';
  end if;
  return new;
end $$;
