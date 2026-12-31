-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- `witan maintain` (REQ-CRYPT-056): what the item store needs so that a deleted value does not stay in its files.

-- No planner statistics of any `bytea` column. ANALYZE copies whole sampled values to `pg_statistic`, where they outlive the row, and the server never searches
-- by the content of such a column except through a unique index. The change of a column to its own type removes the statistics rows it has (as in migration
-- 0061; no table is rewritten), in the same transaction and under the same lock as the new target. It takes every table there is, so a table that an earlier
-- migration added is covered; a later one sets the target itself (a test walks the catalog).
-- PostgreSQL refuses the change for a column that a trigger names, so such a trigger is made again from its own definition.
do $$
declare
  t record;
  triggers text[];
  d text;
begin
  for t in
    select c.oid, format('%I.%I', n.nspname, c.relname) as name, array_agg(a.attnum::int) as columns,
           string_agg(format('alter column %1$I set statistics 0, alter column %1$I type bytea', a.attname), ', ') as change
      from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace
     where a.atttypid = 'bytea'::regtype and a.attnum > 0 and not a.attisdropped and c.relkind in ('r', 'p') and n.nspname in ('public', 'readlog', 'search')
     group by c.oid, n.nspname, c.relname order by 2
  loop
    triggers := '{}';
    for d in
      select distinct g.tgname from pg_trigger g join pg_depend p on p.classid = 'pg_trigger'::regclass and p.objid = g.oid
       where g.tgrelid = t.oid and not g.tgisinternal and p.refclassid = 'pg_class'::regclass and p.refobjid = t.oid and p.refobjsubid = any (t.columns)
    loop
      triggers := triggers || (select pg_get_triggerdef(g.oid) from pg_trigger g where g.tgrelid = t.oid and g.tgname = d);
      execute format('drop trigger %I on %s', d, t.name);
    end loop;
    execute 'alter table ' || t.name || ' ' || t.change;
    foreach d in array triggers loop
      execute d;
    end loop;
  end loop;
end
$$;

-- The index holds words of notes. Every pass of autovacuum frees the rows that were removed, also a single one, and always from the index of the table too.
alter table search.entries set (
  autovacuum_vacuum_threshold = 0, autovacuum_vacuum_scale_factor = 0, vacuum_index_cleanup = on,
  toast.autovacuum_vacuum_threshold = 0, toast.autovacuum_vacuum_scale_factor = 0, toast.vacuum_index_cleanup = on
);

-- The start of the last `witan maintain` that proved both databases clean: what was deleted later can still be there. Class M (a time); owner role only, no grant.
create table storage_maintenance (
  singleton boolean primary key default true check (singleton),
  proven_at timestamptz not null
);
revoke all on storage_maintenance from public;
comment on table storage_maintenance is 'class M: the start of the last witan maintain that proved its result; owner role only';

-- Down Migration
drop table storage_maintenance;
alter table search.entries reset (
  autovacuum_vacuum_threshold, autovacuum_vacuum_scale_factor, vacuum_index_cleanup,
  toast.autovacuum_vacuum_threshold, toast.autovacuum_vacuum_scale_factor, toast.vacuum_index_cleanup
);
do $$
declare
  t record;
begin
  for t in
    select a.attrelid::regclass as name, a.attname from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace
     where a.atttypid = 'bytea'::regtype and a.attnum > 0 and not a.attisdropped and c.relkind in ('r', 'p') and n.nspname in ('public', 'readlog', 'search')
  loop
    execute format('alter table %s alter column %I set statistics -1', t.name, t.attname);
  end loop;
end
$$;
