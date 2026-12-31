-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The erasure log (REQ-CRYPT-054, 132): one entry for each version whose data key was destroyed. Class M values only, never a key. It is kept for the life of the
-- deployment, and entries are numbered from 1 without gaps, so that a missing one shows. No role holds a grant on it: the functions below are the only way in.
create table erasure_log (
  entry bigint primary key check (entry >= 1),
  kind text not null check (kind in ('version')),
  version_id text not null unique,
  dek_id text not null unique,
  at timestamptz not null,
  action_id text not null
);
revoke all on erasure_log from public;

-- Destroys the data key of an erased version, that is every wrap of it, and records it in the same transaction (REQ-CRYPT-054). False when the key is not shown to
-- belong to this version: then nothing changed. It belongs to it unless the log pairs either of the two with another one, or the key has wraps and none is recorded
-- for `scope`, the scope that the audit record of the delete names. The bytes of a wrap do not count, so a damaged one goes too. Called again for the same pair it
-- removes what may have been added since, and writes no second entry.
create function witan_erase_data_key(vid text, dek text, scope text, at timestamptz, action text) returns boolean language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  -- One writer at a time, until the commit: that keeps the numbers without gaps and the checks below true. Readers do not wait.
  lock table public.erasure_log in exclusive mode;
  if exists (select 1 from public.erasure_log e where (e.version_id = vid) <> (e.dek_id = dek)) then
    return false;
  end if;
  if not exists (select 1 from public.erasure_log e where e.dek_id = dek) then
    if exists (select 1 from public.item_data_keys k where k.dek_id = dek)
       and not exists (select 1 from public.item_data_keys k where k.dek_id = dek and k.scope_id = scope) then
      return false;
    end if;
    insert into public.erasure_log (entry, kind, version_id, dek_id, at, action_id)
      values ((select coalesce(max(e.entry), 0) + 1 from public.erasure_log e), 'version', vid, dek, at, action);
  end if;
  delete from public.item_data_keys k where k.dek_id = dek;
  return true;
end
$$;
revoke all on function witan_erase_data_key(text, text, text, timestamptz, text) from public;
grant execute on function witan_erase_data_key(text, text, text, timestamptz, text) to witan_app;

-- The sweep's part (REQ-CRYPT-032 item 4): wraps of a data key that the log names, whatever the item row says, once they are older than the grace period. The age is
-- checked in the statement that deletes.
create function witan_sweep_erased_keys(grace double precision) returns integer language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  with gone as (
    delete from public.item_data_keys k
     where k.dek_id in (select e.dek_id from public.erasure_log e) and k.created_at < clock_timestamp() - make_interval(secs => grace)
    returning 1
  )
  select count(*)::int from gone
$$;
revoke all on function witan_sweep_erased_keys(double precision) from public;
grant execute on function witan_sweep_erased_keys(double precision) to witan_app;

-- Down Migration
-- The entries are kept for the life of the deployment, so a log that holds one cannot go back: this stops there.
do $$
begin
  if exists (select 1 from erasure_log) then
    raise exception 'the erasure log holds entries and is not dropped';
  end if;
end
$$;
drop function witan_sweep_erased_keys(double precision);
drop function witan_erase_data_key(text, text, text, timestamptz, text);
drop table erasure_log;
