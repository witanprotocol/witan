-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Raising the observation window W (BP-27, REQ-SEC-072 items 2 and 3, REQ-SEC-071 item 5). The serving role `witan_app` holds no UPDATE on
-- `read_log_state` (migration 0014 gives it SELECT of two columns), and it keeps none: the one way for the server to change the window is this function,
-- which only RAISES it, to at most 24 hours, and in the same statement lengthens a write pause in force by the same amount, so a pause ends at its start
-- plus the raised window (REQ-SEC-071 item 5). It takes no time argument and never moves `resume_at` earlier. A pause that ended longer ago than the raise
-- stays in the past; one that ended more recently pauses writes again until its start plus the raised window, which only lengthens and is the stricter
-- reading. Lowering is built later, with its delay (slice 3); until then a lowering is an error here, so the setting cannot be lowered through the server.
--
-- It returns the window it replaced, so the audit record of the change names exactly the value that was in force under the row lock.
create function public.witan_raise_observation_window(p_seconds int) returns int
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  old_w int;
begin
  if p_seconds is null or p_seconds > 86400 then
    raise exception 'the observation window is at most 86400 seconds' using errcode = '22023';
  end if;
  select window_seconds into old_w from public.read_log_state where singleton for update;
  if old_w is null then
    raise exception 'the observation window is not set' using errcode = '55000';
  end if;
  if p_seconds < old_w then
    raise exception 'the observation window is only raised' using errcode = '22023';
  end if;
  update public.read_log_state
     set window_seconds = p_seconds,
         resume_at = case when resume_at is null then null else resume_at + make_interval(secs => p_seconds - old_w) end
   where singleton;
  return old_w;
end $$;

revoke all on function public.witan_raise_observation_window(int) from public;
grant execute on function public.witan_raise_observation_window(int) to witan_app;

-- Down Migration
drop function public.witan_raise_observation_window(int);
