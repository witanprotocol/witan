-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 (slice 3) Task 12: the delayed lowering of the observation window (REQ-SEC-072 item 3, REQ-ADM-070, REQ-CRYPT-118 item 3). `window_seconds`
-- stays the window in force; a lowering is stored as a pending value with the time it comes into force, which is at least the window in force after
-- the change and never earlier than a pending time already stored. Until it is applied, the laundering check and read log expiry keep reading the
-- larger window. The pending value is applied before every change and on the read log maintenance tick, so it may come into force up to one tick
-- late, never early. Column class (REQ-CRYPT-013): both columns are class M settings.
alter table read_log_state
  add column pending_seconds int check (pending_seconds is null or pending_seconds >= 60),
  add column pending_at timestamptz,
  add constraint read_log_state_pending_pair check ((pending_seconds is null) = (pending_at is null));
grant select (pending_seconds, pending_at) on read_log_state to witan_app;

-- Applies a pending lowering whose time has come. No record: the change was recorded when it was asked for.
create function public.witan_apply_observation_window() returns boolean
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  p_s int;
  p_at timestamptz;
begin
  select pending_seconds, pending_at into p_s, p_at from public.read_log_state where singleton for update;
  if p_at is null or p_at > now() then
    return false;
  end if;
  update public.read_log_state set window_seconds = p_s, pending_seconds = null, pending_at = null where singleton;
  return true;
end $$;
revoke all on function public.witan_apply_observation_window() from public;
grant execute on function public.witan_apply_observation_window() to witan_app;

-- A raise first applies a due lowering (so `old` is the window in force) and ends any pending lowering: a raise to the window in force cancels one.
create or replace function public.witan_raise_observation_window(p_seconds int) returns int
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  old_w int;
begin
  if p_seconds is null or p_seconds > 86400 then
    raise exception 'the observation window is at most 86400 seconds' using errcode = '22023';
  end if;
  perform public.witan_apply_observation_window();
  select window_seconds into old_w from public.read_log_state where singleton for update;
  if old_w is null then
    raise exception 'the observation window is not set' using errcode = '55000';
  end if;
  if p_seconds < old_w then
    raise exception 'the observation window is only raised' using errcode = '22023';
  end if;
  update public.read_log_state
     set window_seconds = p_seconds,
         pending_seconds = null,
         pending_at = null,
         resume_at = case when resume_at is null then null else resume_at + make_interval(secs => p_seconds - old_w) end
   where singleton;
  return old_w;
end $$;

-- A lowering: below the window in force, it comes into force once that window has passed, and never earlier than a time already stored.
create function public.witan_lower_observation_window(p_seconds int, out old_w int, out applies_at timestamptz)
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  cur_at timestamptz;
begin
  if p_seconds is null or p_seconds < 60 or p_seconds > 86400 then
    raise exception 'the observation window is 60 to 86400 seconds' using errcode = '22023';
  end if;
  perform public.witan_apply_observation_window();
  select window_seconds, pending_at into old_w, cur_at from public.read_log_state where singleton for update;
  if old_w is null then
    raise exception 'the observation window is not set' using errcode = '55000';
  end if;
  if p_seconds >= old_w then
    raise exception 'a lowering is below the window in force' using errcode = '22023';
  end if;
  applies_at := greatest(coalesce(cur_at, '-infinity'::timestamptz), now() + make_interval(secs => old_w));
  update public.read_log_state set pending_seconds = p_seconds, pending_at = applies_at where singleton;
end $$;
revoke all on function public.witan_lower_observation_window(int) from public;
grant execute on function public.witan_lower_observation_window(int) to witan_app;

-- As for a raise (0033): the serving role's lowering commits only with its `setting.observation_window` record in the same transaction.
create function public.witan_window_lowering_needs_record() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  if session_user <> 'witan_app' then
    return null;
  end if;
  if not exists (
    select 1 from public.audit_records a
     where a.action = 'setting.observation_window'
       and a.xmin = pg_current_xact_id()::xid
       and a.attrs->>'old' = new.window_seconds::text
       and a.attrs->>'new' = new.pending_seconds::text
  ) then
    raise exception 'a lowering of the observation window needs its setting.observation_window record in the same transaction' using errcode = '23514';
  end if;
  return null;
end $$;

create constraint trigger window_lowering_needs_record
  after update of pending_seconds, pending_at on public.read_log_state
  deferrable initially deferred
  for each row when (new.pending_seconds is not null and (old.pending_seconds is distinct from new.pending_seconds or old.pending_at is distinct from new.pending_at))
  execute function public.witan_window_lowering_needs_record();

-- Down Migration
drop trigger window_lowering_needs_record on public.read_log_state;
drop function public.witan_window_lowering_needs_record();
drop function public.witan_lower_observation_window(int);
create or replace function public.witan_raise_observation_window(p_seconds int) returns int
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
drop function public.witan_apply_observation_window();
alter table read_log_state drop constraint read_log_state_pending_pair, drop column pending_at, drop column pending_seconds;
