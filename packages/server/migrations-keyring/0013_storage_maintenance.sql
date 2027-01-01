-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- `witan maintain` (REQ-CRYPT-056): what the keyring needs so that a destroyed key does not stay in its files. The item store's half is its migration
-- 0089, which says why a `bytea` column has no planner statistics.
do $$
declare
  t record;
begin
  for t in
    select format('%I.%I', n.nspname, c.relname) as name, string_agg(format('alter column %1$I set statistics 0, alter column %1$I type bytea', a.attname), ', ') as change
      from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace
     where a.atttypid = 'bytea'::regtype and a.attnum > 0 and not a.attisdropped and c.relkind in ('r', 'p') and n.nspname = 'public'
     group by n.nspname, c.relname order by 1
  loop
    execute 'alter table ' || t.name || ' ' || t.change;
  end loop;
end
$$;

-- The tables whose rows are deleted or replaced: every pass of autovacuum frees them, also a single one, and always from the indexes too.
do $$
declare
  t text;
begin
  foreach t in array array['item_data_keys', 'person_keys', 'signing_keys', 'builtin_lookup', 'record_floors'] loop
    execute format('alter table %I set (autovacuum_vacuum_threshold = 0, autovacuum_vacuum_scale_factor = 0, vacuum_index_cleanup = on)', t);
  end loop;
end
$$;

-- Down Migration
do $$
declare
  t record;
begin
  for t in select c.oid::regclass as name from pg_class c where c.relnamespace = 'public'::regnamespace and c.relkind = 'r' and c.relname in ('item_data_keys', 'person_keys', 'signing_keys', 'builtin_lookup', 'record_floors') loop
    execute format('alter table %s reset (autovacuum_vacuum_threshold, autovacuum_vacuum_scale_factor, vacuum_index_cleanup)', t.name);
  end loop;
  for t in
    select a.attrelid::regclass as name, a.attname from pg_attribute a join pg_class c on c.oid = a.attrelid
     where a.atttypid = 'bytea'::regtype and a.attnum > 0 and not a.attisdropped and c.relkind in ('r', 'p') and c.relnamespace = 'public'::regnamespace
  loop
    execute format('alter table %s alter column %I set statistics -1', t.name, t.attname);
  end loop;
end
$$;
