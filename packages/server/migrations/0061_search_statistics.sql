-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-41 (REQ-CRYPT-012, ruling #264): `search.entries` is UNLOGGED, but its planner statistics are not: ANALYZE writes the most common lexemes of `tsv`
-- (words of item content, private ones included) and histogram bounds of `embedding` (whole vectors) to `pg_statistic`, a logged catalog, so they reach the WAL
-- and every physical backup. This migration, in one transaction, turns the statistics of both columns off and removes the rows ANALYZE wrote. The removed rows
-- stay in the catalog's files as dead tuples until the catalog is rewritten; that rewrite cannot run in a transaction, so the server runs it right after the
-- migrations (`finishStorageRewrite` in src/db/migrate.ts, through src/upgrade/physical.ts) and does not serve until it has proved it.
-- The lock comes first, so no ANALYZE (manual or autovacuum) can run between the decision below and the change of the targets (Sol S1).
lock table search.entries in access exclusive mode;

-- The pending rewrite, committed together with the clear, so a stop anywhere after this point leaves it on disk (Rex X1). `cleared_xid` is this transaction:
-- the rewrite is proven only once no session, slot or prepared transaction can still see a row version this transaction removed.
-- Column classes (REQ-CRYPT-013): every column M (a name, a time, a transaction ID). The serving role has no privilege on this table (no grant).
create table storage_rewrite_pending (
  what text primary key check (what in ('search_statistics')),
  since timestamptz not null default now(),
  cleared_xid xid8 not null default pg_current_xact_id()
);
revoke all on storage_rewrite_pending from public;
comment on table storage_rewrite_pending is 'class M: a storage rewrite the server must finish before it serves; owner role only (BP-41)';

-- A projection that is empty and has no statistics needs no rewrite (a new store). Any row, analysed or not, needs one: an ANALYZE may have run at any time.
insert into storage_rewrite_pending (what)
select 'search_statistics'
 where exists (select 1 from search.entries)
    or exists (select 1 from pg_stats where schemaname = 'search' and tablename = 'entries');

-- Statistics target 0: ANALYZE (manual or autovacuum) no longer samples the two content columns. A change of each column to its own type removes the
-- statistics rows of the column on every PostgreSQL version (no table rewrite: the type is the same).
alter table search.entries
  alter column tsv set statistics 0,
  alter column embedding set statistics 0,
  alter column tsv type tsvector,
  alter column embedding type vector;

-- Down Migration
alter table search.entries alter column tsv set statistics -1, alter column embedding set statistics -1;
drop table if exists storage_rewrite_pending;
