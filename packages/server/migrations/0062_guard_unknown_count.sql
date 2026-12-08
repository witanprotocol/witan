-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-45 (Sol round 2, finding 3): the count of `account_guard` rows of kind `unknown`, so the cap check of a password reservation (REQ-SEC-062 item 5,
-- BP-26 fix round 1 item 11) is one read of one row for every request, known or unknown, instead of a scan of up to the cap's number of rows.
-- Column classes (REQ-CRYPT-013): both M (a constant key and a count). It holds no name, MAC, handle or address: one number for the whole table, which
-- follows the rows in and out, so it lives no longer than they do (REQ-CRYPT-111 item 3).
-- The count is kept by statement triggers on `account_guard`, so every path that adds or removes such a row (the reservation, the count of a mismatched name,
-- the expiry function, the upgrade's cutover, the test seam) keeps it right without code of its own. A statement that adds or removes no such row does not
-- touch the count's row, so a known name never waits on its lock. `kind` is never updated by any path; the triggers do not follow an update of it.
-- The serving role may only read it, and only with the guard setting, as the guard tables (migration 0035).
create table account_guard_unknown_count (
  singleton boolean primary key default true check (singleton),
  n bigint not null default 0 check (n >= 0)
);
comment on table account_guard_unknown_count is 'class M: the number of account_guard rows of kind unknown (BP-45)';
insert into account_guard_unknown_count (n) select count(*) from account_guard where kind = 'unknown';
grant select on account_guard_unknown_count to witan_app;
alter table account_guard_unknown_count enable row level security;
alter table account_guard_unknown_count force row level security;
create policy account_guard_unknown_count_app_read on account_guard_unknown_count for select to witan_app using (current_setting('witan.guard', true) = '1');

create function witan_guard_unknown_added() returns trigger language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  d bigint;
begin
  select count(*) into d from added where kind = 'unknown';
  if d > 0 then
    update public.account_guard_unknown_count set n = n + d;
  end if;
  return null;
end $$;
create function witan_guard_unknown_removed() returns trigger language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  d bigint;
begin
  select count(*) into d from removed where kind = 'unknown';
  if d > 0 then
    update public.account_guard_unknown_count set n = greatest(n - d, 0);
  end if;
  return null;
end $$;
create function witan_guard_unknown_truncated() returns trigger language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  update public.account_guard_unknown_count set n = 0;
  return null;
end $$;
revoke all on function witan_guard_unknown_added() from public;
revoke all on function witan_guard_unknown_removed() from public;
revoke all on function witan_guard_unknown_truncated() from public;
create trigger account_guard_unknown_added after insert on account_guard referencing new table as added for each statement execute function witan_guard_unknown_added();
create trigger account_guard_unknown_removed after delete on account_guard referencing old table as removed for each statement execute function witan_guard_unknown_removed();
create trigger account_guard_unknown_truncated after truncate on account_guard for each statement execute function witan_guard_unknown_truncated();

-- Down Migration
drop trigger account_guard_unknown_truncated on account_guard;
drop trigger account_guard_unknown_removed on account_guard;
drop trigger account_guard_unknown_added on account_guard;
drop function witan_guard_unknown_truncated();
drop function witan_guard_unknown_removed();
drop function witan_guard_unknown_added();
drop table account_guard_unknown_count;
