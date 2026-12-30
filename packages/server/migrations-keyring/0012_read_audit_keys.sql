-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The read audit period keys (REQ-CRYPT-074): one random key for each calendar week (UTC, from Monday), wrapped by the shared key of `epoch`. `week` is not
-- unique: after a restore of the keyring, or when its key does not open, a week can need a second key. `use_count` counts the seals reserved under the key (REQ-CRYPT-023).
create table read_audit_period_keys (
  key_id text primary key,
  week date not null check (extract(isodow from week) = 1),
  wrapped bytea not null,
  epoch int not null,
  use_count bigint not null check (use_count >= 0 and use_count < 2147483648)
-- The table holds about 14 rows, so the usual threshold would leave a destroyed key in its file for months. Zero has every autovacuum pass free it.
) with (autovacuum_vacuum_threshold = 0, autovacuum_vacuum_scale_factor = 0);
create index read_audit_period_keys_week on read_audit_period_keys (week);

-- A key goes once every record sealed under it has passed its retention: 90 full days after the last day of its week, so 97 days after its Monday. The date
-- alone decides, never the rows of the item store: a restored row keeps no key alive. Split as in the item store (migration 0085).
create function witan_read_audit_destroy_keys_at(today date) returns setof text language sql security definer set search_path = pg_catalog, pg_temp as $$
  delete from public.read_audit_period_keys where week <= today - 97 returning key_id
$$;
create function witan_read_audit_destroy_keys() returns setof text language sql security definer set search_path = pg_catalog, pg_temp as $$
  select public.witan_read_audit_destroy_keys_at((now() at time zone 'UTC')::date)
$$;
revoke all on function witan_read_audit_destroy_keys_at(date) from public;
revoke all on function witan_read_audit_destroy_keys() from public;

grant select, insert on read_audit_period_keys to witan_app;
grant update (use_count) on read_audit_period_keys to witan_app;
grant execute on function witan_read_audit_destroy_keys() to witan_app;

-- Down Migration
drop function witan_read_audit_destroy_keys();
drop function witan_read_audit_destroy_keys_at(date);
drop table read_audit_period_keys;
