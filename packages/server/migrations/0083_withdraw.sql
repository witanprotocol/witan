-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Withdraw (T15, REQ-WRT-036): the writer takes back their own pending version. It returns to their private scope as it was written.

-- Where an event was made (`spec/provenance.md`). Null: the event is from before this column, or its writer does not set it yet.
alter table version_events add column channel text check (channel in ('mcp', 'approval_page', 'brain_page', 'admin', 'system'));
-- The agent an event was made through. Null: the person acted on a page, or the event was written without it, as above.
alter table version_events add column agent_client_id text;

-- Locks the caller's own version for a withdraw. A definer function because the writer's connection has no UPDATE policy for a pending version,
-- and PostgreSQL asks for one for a row lock too. It tells the caller nothing about a version of someone else: false, as for an unknown ID.
create function witan_withdraw_lock(vid text) returns boolean language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform 1 from public.item_versions v where v.id = vid and v.writer_handle = current_setting('witan.person', true) for update;
  return found;
end
$$;
revoke all on function witan_withdraw_lock(text) from public;
grant execute on function witan_withdraw_lock(text) to witan_app;

-- The whole withdraw, for the writer only: the version is private again with no target, its open proposal is withdrawn, every declassification of it is void
-- and a `withdraw` event names the writer and the agent. `witan.private_scope` is set only when the caller may read the private scope, the agent
-- included, so both principals count here too. Returns false when the caller may not (not the writer, not pending, no open proposal): then nothing changed.
create function witan_withdraw_version(vid text, at timestamptz, via text, agent text) returns boolean language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  person text := current_setting('witan.person', true);
  moved integer;
begin
  update public.item_versions v set status = 'private', target_scope_id = null, target_scope_kind = null
   where v.id = vid and v.status = 'pending' and v.writer_handle = person and v.scope_id = current_setting('witan.private_scope', true)
     and exists (select 1 from public.proposals p where p.version_id = v.id and p.state = 'open');
  get diagnostics moved = row_count;
  if moved <> 1 then
    return false;
  end if;
  update public.proposals set state = 'withdrawn', decided_at = at, decided_by = person where version_id = vid and state = 'open';
  update public.declassifications set state = 'void', confirmed_by = null, confirmed_at = null where proposal_version_id = vid and state in ('required', 'confirmed');
  insert into public.version_events (version_id, event, actor_handle, agent_client_id, at, channel) values (vid, 'withdraw', person, agent, at, via);
  return true;
end
$$;
revoke all on function witan_withdraw_version(text, timestamptz, text, text) from public;
grant execute on function witan_withdraw_version(text, timestamptz, text, text) to witan_app;

-- Down Migration
drop function witan_withdraw_version(text, timestamptz, text, text);
drop function witan_withdraw_lock(text);
alter table version_events drop column agent_client_id;
alter table version_events drop column channel;
