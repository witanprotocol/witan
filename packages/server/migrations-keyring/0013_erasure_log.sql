-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The erasure log (REQ-CRYPT-054, 132): one entry for each version whose data key was destroyed. Class M values only, never a key. It is kept for the life of the
-- deployment, and entries are numbered from 1 without gaps, so that a missing one shows. No role holds a grant on it: the function below is the only way in.
create table erasure_log (
  entry bigint primary key check (entry >= 1),
  kind text not null check (kind in ('version')),
  version_id text not null,
  dek_id text not null unique,
  at timestamptz not null,
  action_id text not null
);
revoke all on erasure_log from public;

-- Destroys a data key, that is every wrap of it, and records it in the same transaction. Called again for the same key it removes what may have been added since,
-- and writes no second entry.
create function witan_erase_data_key(vid text, dek text, at timestamptz, action text) returns void language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  delete from public.item_data_keys where dek_id = dek;
  -- One writer at a time, until the commit: that is what keeps the numbers without gaps. Readers do not wait.
  lock table public.erasure_log in exclusive mode;
  insert into public.erasure_log (entry, kind, version_id, dek_id, at, action_id)
    select coalesce((select max(e.entry) from public.erasure_log e), 0) + 1, 'version', vid, dek, at, action
     where not exists (select 1 from public.erasure_log e where e.dek_id = dek);
end
$$;
revoke all on function witan_erase_data_key(text, text, timestamptz, text) from public;
grant execute on function witan_erase_data_key(text, text, timestamptz, text) to witan_app;

-- Down Migration
drop function witan_erase_data_key(text, text, timestamptz, text);
drop table erasure_log;
