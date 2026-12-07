-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-33 (slice 2c) Task 8: a built-in group's name is sealed (REQ-CRYPT-124, type `directory_group/1`, class S), with no plaintext uniqueness and no lookup
-- entry: a group is found by its ID, and a name is compared in memory after it is opened (REQ-PRIN-007: membership never reads a name).
-- Column classes after this migration (REQ-CRYPT-013): id M, sealed_name S, created_at M. `name` (plaintext, unique) is gone when `groups` is empty, which is
-- the case of a new store; on a store with groups (plan decision 1) this migration only adds the nullable sealed column, and the one-time upgrade seals
-- every name, makes `sealed_name` not null and drops `name` with its unique constraint.
alter table groups add column sealed_name bytea;
do $$
begin
  if (select count(*) from groups) = 0 then
    alter table groups drop column name;
    alter table groups alter column sealed_name set not null;
  end if;
end
$$;
comment on column groups.sealed_name is 'class S: the group name sealed as directory_group/1 under the scope metadata key (REQ-CRYPT-124)';

-- Down Migration
-- The plaintext names cannot be restored from sealed ones; an empty table gets an empty column back.
do $$
begin
  if not exists (select 1 from information_schema.columns where table_schema = current_schema() and table_name = 'groups' and column_name = 'name') then
    alter table groups add column name text;
    update groups set name = id::text;
    alter table groups alter column name set not null;
    alter table groups add constraint groups_name_key unique (name);
  end if;
end
$$;
alter table groups drop column if exists sealed_name;
