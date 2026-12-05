-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 3: sign-in throttling (REQ-SEC-062, REQ-SEC-075, REQ-CRYPT-111 item 3). Both tables are class M (REQ-CRYPT-013): counters, times and flags only,
-- never a secret, a name or an address. The key of `account_guard` is a person handle for a real account, or, for a name that matches no account, an
-- HMAC of the normalised name under the lookup key, so no account name is stored anywhere. `source_guard` is keyed by an HMAC of the client address.
-- One locked row per account serves the password counter now and the second-factor counter from Task 6 (the `factor_*` and `totp_*` columns exist
-- here so the password path can be tested never to write them).
create table account_guard (
  subject text primary key,
  kind text not null check (kind in ('person', 'unknown')),
  pw_failures int not null default 0,
  pw_wait_until timestamptz,
  pw_disabled boolean not null default false,
  pw_reservation uuid,
  pw_longest_wait boolean not null default false,
  factor_failures int not null default 0,
  factor_wait_until timestamptz,
  totp_disabled boolean not null default false,
  totp_last_step bigint,
  window_started timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table source_guard (
  source text primary key,
  failures int not null default 0,
  wait_until timestamptz,
  window_started timestamptz not null default now()
);

-- Row-level security is forced and only the account code opens it: it sets `witan.guard` to 1 in its own transaction. No delete grant exists, so no
-- path can delete the guard row of a real account; rows of kind `unknown` and source rows expire through the definer function below, which is the
-- only way a row leaves (the same shape as witan_dek_states).
grant select, insert, update on account_guard, source_guard to witan_app;
alter table account_guard enable row level security;
alter table account_guard force row level security;
alter table source_guard enable row level security;
alter table source_guard force row level security;
create policy account_guard_app_all on account_guard for all to witan_app using (current_setting('witan.guard', true) = '1') with check (current_setting('witan.guard', true) = '1');
create policy source_guard_app_all on source_guard for all to witan_app using (current_setting('witan.guard', true) = '1') with check (current_setting('witan.guard', true) = '1');

create function witan_guard_expire(cutoff timestamptz) returns int language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  n int;
  m int;
begin
  delete from public.account_guard where kind = 'unknown' and window_started < cutoff;
  get diagnostics n = row_count;
  delete from public.source_guard where window_started < cutoff;
  get diagnostics m = row_count;
  return n + m;
end $$;
revoke all on function witan_guard_expire(timestamptz) from public;
grant execute on function witan_guard_expire(timestamptz) to witan_app;

-- Down Migration
drop function witan_guard_expire(timestamptz);
drop table source_guard;
drop table account_guard;
