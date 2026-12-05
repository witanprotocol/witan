-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- A raise of the observation window commits only with its audit record (BP-27 fix round 1 item 10, REQ-AUD-020, REQ-SEC-072). The serving role may
-- call `witan_raise_observation_window` on any connection, so nothing but the code of `changeObservationWindow` made the record exist. This deferred
-- constraint trigger checks, at COMMIT, that a `setting.observation_window` record naming the old and the new value was written by the same
-- transaction; without it the whole transaction, and so the raise, fails. It fires only for a raise (a lowering is an error in the function, and a
-- reset by the owner is not a raise). It binds the sessions of the serving role (`witan_app`): the owner can do anything to its own table, and the
-- threat is the role the server's request code runs as.
create function public.witan_window_raise_needs_record() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  if session_user <> 'witan_app' then
    return null;
  end if;
  if not exists (
    select 1 from public.audit_records a
     where a.action = 'setting.observation_window'
       and a.xmin = pg_current_xact_id()::xid
       and a.attrs->>'old' = old.window_seconds::text
       and a.attrs->>'new' = new.window_seconds::text
  ) then
    raise exception 'a raise of the observation window needs its setting.observation_window record in the same transaction' using errcode = '23514';
  end if;
  return null;
end $$;

create constraint trigger window_raise_needs_record
  after update of window_seconds on public.read_log_state
  deferrable initially deferred
  for each row when (new.window_seconds > old.window_seconds)
  execute function public.witan_window_raise_needs_record();

-- Down Migration
drop trigger window_raise_needs_record on public.read_log_state;
drop function public.witan_window_raise_needs_record();
