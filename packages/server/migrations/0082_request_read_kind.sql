-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- What a declassification request shows is recorded with a kind of its own, `request` (REQ-SEC-070 item 5): in the read log, and from there in the source
-- snapshot of what the person writes later. It counts as a read in every rule; it is never returned as a source (REQ-PROV-007), and it asks more of the
-- steward who confirms the later proposal (REQ-SEC-037). Class M in the snapshot, class P in the read log like its entry (REQ-CRYPT-013). A later kind is
-- added to the checks below.

-- An entry from before this migration counts as a full read. `if exists`: a logical dump leaves the read log store out (REQ-CRYPT-118), so on a restored item
-- store it is missing here, and the startup creates it, with this column, after the migrations (`src/items/read-log-store.ts`).
alter table if exists readlog.entries add column if not exists kind text not null default 'read' check (kind in ('read', 'request'));

-- A `request` row is a direct row like a declared or observed one: no via.
alter table version_sources drop constraint version_sources_kind_check;
alter table version_sources add constraint version_sources_kind_check check (kind in ('declared', 'observed', 'chain', 'request'));

-- One row for each edge and recorded scope: a version recorded under two scopes counts in both, as a direct source and in the chain (REQ-SEC-059, 070 item 5).
-- From the declared sources and the read log a version has at most one direct row of another kind than `request`; the writer's own private notes can add more, each
-- under another scope (`snapshotForWrite`, `src/items/provenance.ts`).
alter table version_sources drop constraint version_sources_edge;
alter table version_sources add constraint version_sources_edge unique nulls not distinct (version_id, source_version_id, via_version_id, recorded_scope_id);

-- The one definition of who may confirm (migration 0043), with one more condition: when a direct source of the proposal has the kind `request`, the steward is
-- also a member of every recorded scope of its direct sources, whether or not that scope needs a confirmation, except the org scope and private scopes. A
-- recorded scope that does not exist lets nobody qualify. Those scopes are read once for a call, not once for each candidate.
create or replace function witan_declass_qualifying(vid text, recorded text) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  with direct as materialized (
    select distinct r.recorded_scope_id as sc
      from public.version_sources r
     where r.version_id = vid and r.kind <> 'chain'
       and exists (select 1 from public.version_sources q where q.version_id = vid and q.kind = 'request')
       and not exists (select 1 from public.scopes rs where rs.id = r.recorded_scope_id and rs.kind in ('org', 'private'))
  )
  select p.person_handle
    from public.persons p
    join public.users u on u.person_id = p.id and u.status = 'active'
   where (
           exists (select 1 from public.scopes s where s.id = recorded and s.kind = 'org') and u.is_admin
           or exists (select 1 from public.scope_stewards st where st.scope_id = recorded and st.person_id = p.id)
         )
     and (
           exists (select 1 from public.scopes s where s.id = recorded and s.kind = 'org')
           or exists (
                select 1 from public.scope_groups sg join public.group_members gm on gm.group_id = sg.group_id
                 where sg.scope_id = recorded and gm.person_id = p.id
              )
         )
     and not exists (
           select 1
             from public.declassifications d
             join public.scopes ds on ds.id = d.recorded_scope_id
            where d.proposal_version_id = vid and d.state <> 'void' and d.recorded_scope_id <> recorded and ds.kind <> 'org'
              and not exists (
                    select 1 from public.scope_groups sg join public.group_members gm on gm.group_id = sg.group_id
                     where sg.scope_id = d.recorded_scope_id and gm.person_id = p.id
                  )
         )
     and not exists (
           select 1 from direct
            where not exists (
                    select 1 from public.scope_groups sg join public.group_members gm on gm.group_id = sg.group_id
                     where sg.scope_id = direct.sc and gm.person_id = p.id
                  )
         )
   order by p.person_handle
$$;

-- Down Migration
-- For development only: a `request` row becomes an ordinary source here. An operator goes back by
-- restoring the backup made before the upgrade (`docs/operators.md`).
create or replace function witan_declass_qualifying(vid text, recorded text) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select p.person_handle
    from public.persons p
    join public.users u on u.person_id = p.id and u.status = 'active'
   where (
           exists (select 1 from public.scopes s where s.id = recorded and s.kind = 'org') and u.is_admin
           or exists (select 1 from public.scope_stewards st where st.scope_id = recorded and st.person_id = p.id)
         )
     and (
           exists (select 1 from public.scopes s where s.id = recorded and s.kind = 'org')
           or exists (
                select 1 from public.scope_groups sg join public.group_members gm on gm.group_id = sg.group_id
                 where sg.scope_id = recorded and gm.person_id = p.id
              )
         )
     and not exists (
           select 1
             from public.declassifications d
             join public.scopes ds on ds.id = d.recorded_scope_id
            where d.proposal_version_id = vid and d.state <> 'void' and d.recorded_scope_id <> recorded and ds.kind <> 'org'
              and not exists (
                    select 1 from public.scope_groups sg join public.group_members gm on gm.group_id = sg.group_id
                     where sg.scope_id = d.recorded_scope_id and gm.person_id = p.id
                  )
         )
   order by p.person_handle
$$;
-- One row for each edge again: an ordinary row stays before a `request` row, then the lowest scope ID.
delete from version_sources r using version_sources o
 where r.version_id = o.version_id and r.source_version_id = o.source_version_id and r.via_version_id is not distinct from o.via_version_id
   and (r.kind = 'request', r.recorded_scope_id) > (o.kind = 'request', o.recorded_scope_id);
update version_sources set kind = 'observed' where kind = 'request';
alter table version_sources drop constraint version_sources_edge;
alter table version_sources add constraint version_sources_edge unique nulls not distinct (version_id, source_version_id, via_version_id);
alter table version_sources drop constraint version_sources_kind_check;
alter table version_sources add constraint version_sources_kind_check check (kind in ('declared', 'observed', 'chain'));
alter table if exists readlog.entries drop column if exists kind;
