-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The read audit (REQ-CRYPT-073, 074): one row for each request that decrypted a title or content. Column class (REQ-CRYPT-013): `record_id` (random, holds no
-- time and no sequence), `person_handle`, `day` (UTC, no time of day) and `key_id` are class M; everything else (the agent or none, the session, the exact time,
-- each version and what was shown of it) is class S, in `sealed`, under the period key of the week. No column may be added in clear.
create table read_audit (
  record_id text primary key,
  person_handle text not null,
  day date not null,
  key_id text not null,
  sealed bytea not null
);
-- The order the operator's command reads in, and the retention.
create index read_audit_day on read_audit (day, record_id);

-- Retention: a record goes once 90 full days have passed after the day it was written. The function that takes the date is for the owner (and the test build);
-- the serving role gets the one without an argument, so it can delete nothing before its time.
create function witan_read_audit_expire_at(today date) returns int language sql security definer set search_path = pg_catalog, pg_temp as $$
  with gone as (delete from public.read_audit where day < today - 90 returning 1) select count(*)::int from gone
$$;
create function witan_read_audit_expire() returns int language sql security definer set search_path = pg_catalog, pg_temp as $$
  select public.witan_read_audit_expire_at((now() at time zone 'UTC')::date)
$$;
revoke all on function witan_read_audit_expire_at(date) from public;
revoke all on function witan_read_audit_expire() from public;

-- The serving role adds records and nothing else: it cannot read, change or delete one. The operator's command runs as the owner.
grant insert on read_audit to witan_app;
grant execute on function witan_read_audit_expire() to witan_app;

-- Down Migration
drop function witan_read_audit_expire();
drop function witan_read_audit_expire_at(date);
drop table read_audit;
