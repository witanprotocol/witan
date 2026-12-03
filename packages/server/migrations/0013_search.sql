-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The search projection (REQ-CRYPT-012, 126; REQ-RET-002, 010). A derived index, never a source of truth: status and scope always come from
-- item_versions. UNLOGGED, so it is outside WAL, base backups and replicas, and a crash empties it together with `search.state`, which is what makes
-- search answer `unavailable` until the rebuild has finished. No approximate vector index and no other index: ranking is an exact scan over the
-- already filtered set (ruling #135). `embedding` has no fixed dimension so the model can change; a rebuild writes `search.state` with the model ID.
create schema search;

create unlogged table search.entries (
  version_id text primary key,
  tsv tsvector not null,
  embedding vector not null
);

-- One row, written by the rebuild only when every eligible version is indexed or reported (REQ-CRYPT-126 item 6).
create unlogged table search.state (
  singleton boolean primary key default true check (singleton),
  built_at timestamptz not null,
  model_id text not null,
  row_count int not null
);

-- The count of versions eligible for search, taken independently of the path the rebuild reads through: owned by the owner role, so no indexer
-- policy can hide a row from it. Slice 5 adds the erasure records that exclude erased versions; in 2a it counts every live version.
create function search.indexable_count() returns int language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select count(*)::int from public.item_versions where status in ('private', 'pending', 'published')
$$;
revoke all on function search.indexable_count() from public;

grant usage on schema search to witan_app, witan_indexer;
-- The request path writes the projection row of the version it has just written, and ranks over the rows of the versions it may see.
grant select, insert on search.entries to witan_app;
grant select on search.state to witan_app;
-- The rebuild: reads item_versions through its own policy and writes `search.*`, nothing else (no read log, no scopes, no child tables).
grant select, insert, delete on search.entries to witan_indexer;
grant select, insert, delete on search.state to witan_indexer;
grant execute on function search.indexable_count() to witan_indexer;

alter table search.entries enable row level security;
alter table search.entries force row level security;

-- A row is visible exactly when its version is (the subquery runs under item_versions' own policy for the request).
create policy entries_app_select on search.entries for select to witan_app using (
  exists (select 1 from item_versions v where v.id = entries.version_id)
);
create policy entries_app_insert on search.entries for insert to witan_app with check (witan_caller_wrote_version(entries.version_id));
-- The indexer sees and removes every row (a stale row for a version that is gone must be removable) and writes rows only for versions that exist.
create policy entries_indexer_select on search.entries for select to witan_indexer using (version_id is not null);
create policy entries_indexer_insert on search.entries for insert to witan_indexer with check (exists (select 1 from item_versions v where v.id = entries.version_id));
create policy entries_indexer_delete on search.entries for delete to witan_indexer using (version_id is not null);

-- Down Migration
drop schema search cascade;
