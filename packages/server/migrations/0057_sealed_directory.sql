-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-33 (slice 2c) Task 5: the built-in account name and password hash leave the `users` table (REQ-CRYPT-111 items 1 and 2, REQ-CRYPT-129). They live in
-- the sealed person record (`account_records`, class S) and are found through the keyring's lookup entry; this table keeps only what is not class S.
-- Column classes after this migration (REQ-CRYPT-013): person_id M, status M, is_admin M, created_at M. `username` (was class S in intent, plaintext in
-- 2b) and `password_hash` no longer exist here.
--
-- Option A (plan decision 1): the columns are dropped here only when `users` is empty, which is the case of a new store. On a store with accounts
-- this migration changes nothing at all: the 2b layout, with its `users_username_lower` uniqueness index, stays intact until the one-time upgrade has
-- sealed every account and drops the columns itself (a refused upgrade therefore leaves a working 2b store). The drop also removes the index.
do $$
begin
  if (select count(*) from users) = 0 then
    alter table users drop column username, drop column password_hash;
  end if;
end
$$;

-- Down Migration
-- The 2b columns cannot be restored with their values; an empty store gets empty columns back.
do $$
begin
  if not exists (select 1 from information_schema.columns where table_schema = current_schema() and table_name = 'users' and column_name = 'username') then
    alter table users add column username text not null default '', add column password_hash text not null default '';
    alter table users alter column username drop default, alter column password_hash drop default;
    create unique index users_username_lower on users (lower(username));
  end if;
end
$$;
