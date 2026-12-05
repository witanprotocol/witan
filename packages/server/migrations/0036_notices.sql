-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 4: next-sign-in notices (REQ-SEC-062 item 4, REQ-SEC-075 item 2, REQ-SEC-076 item 5, REQ-SEC-077 item 5). There is no out-of-band channel in
-- 2b, so every notice is shown at the recipient's next sign-in. Class M (REQ-CRYPT-013): handles, an enum kind, an enum actor role and times. No name,
-- address, factor name or secret. `subject_handle` is the account the event is about, so the page can say "your account" or "another account".
create table notices (
  id uuid primary key default gen_random_uuid(),
  person_handle text not null references persons (person_handle),
  subject_handle text not null references persons (person_handle),
  kind text not null check (kind in (
    'password_reenabled', 'factor_bound', 'factor_removed', 'factor_disabled', 'factors_reset', 'recovery_used', 'recovery_codes_reissued', 'first_factor_privileged'
  )),
  actor_role text not null check (actor_role in ('holder', 'admin', 'local_operator')),
  created_at timestamptz not null,
  dismissed_at timestamptz
);
create index notices_unread on notices (person_handle) where dismissed_at is null;

-- Forced row-level security keyed by the recipient. Reading and dismissing see only the rows of `witan.account`; writing rows for other recipients (the
-- admins of the org) needs `witan.notify`, which only the notice code sets, inside the transaction of the change that causes the notice. No delete grant.
grant select, insert, update on notices to witan_app;
alter table notices enable row level security;
alter table notices force row level security;
create policy notices_app_select on notices for select to witan_app using (person_handle = current_setting('witan.account', true));
create policy notices_app_update on notices for update to witan_app
  using (person_handle = current_setting('witan.account', true)) with check (person_handle = current_setting('witan.account', true));
create policy notices_app_insert on notices for insert to witan_app with check (current_setting('witan.notify', true) = '1');

-- The interstitial is shown once per page session; the notices stay until their recipient dismisses them.
alter table page_sessions add column notices_shown_at timestamptz;

-- Down Migration
alter table page_sessions drop column notices_shown_at;
drop table notices;
