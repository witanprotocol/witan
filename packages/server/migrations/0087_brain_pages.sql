-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The Brain pages (spec/brain-page.md): titles seen in a list, and the index behind "Used in".

-- A title seen in a list is recorded with a kind of its own, `listed` (REQ-SEC-084). `if exists`: an item store restored from a dump has no read log store yet
-- (REQ-CRYPT-118); the startup creates it with the same check (`src/items/read-log-store.ts`).
alter table if exists readlog.entries drop constraint if exists entries_kind_check;
alter table if exists readlog.entries add constraint entries_kind_check check (kind in ('read', 'request', 'listed'));

-- The listed scopes of a version (REQ-SEC-084 items 3 and 4): scope IDs only, never which title was seen, how many or when. They are no part of the source
-- set or the source chain, and no tool result, export or page names them but the declassification page of that scope.
create table version_listed_scopes (
  version_id text not null references item_versions (id) on delete cascade,
  scope_id text not null,
  primary key (version_id, scope_id)
);
grant select, insert on version_listed_scopes to witan_app;
alter table version_listed_scopes enable row level security;
alter table version_listed_scopes force row level security;
create policy version_listed_scopes_app_select on version_listed_scopes for select to witan_app using (
  exists (select 1 from item_versions v where v.id = version_listed_scopes.version_id)
);
create policy version_listed_scopes_app_insert on version_listed_scopes for insert to witan_app with check (witan_caller_wrote_version(version_listed_scopes.version_id));

-- The listed scopes of the person's own private versions, whatever the agent of this request may read, as `witan_source_rows` gives their sources.
create function witan_own_listed_scopes(ids text[]) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select distinct l.scope_id
    from public.version_listed_scopes l join public.item_versions v on v.id = l.version_id
   where l.version_id = any (ids) and v.scope_kind = 'private'
     and nullif(current_setting('witan.person', true), '') is not null and v.writer_handle = current_setting('witan.person', true)
$$;
revoke all on function witan_own_listed_scopes(text[]) from public;
grant execute on function witan_own_listed_scopes(text[]) to witan_app;

-- A title is not a read: an entry of the kind `listed` gives nobody the sources of the version (migration 0012). The body is not checked when the
-- function is made, because a restored item store has no read log store yet (see above).
set local check_function_bodies = off;
create or replace function witan_source_rows(ids text[]) returns setof version_sources language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select s.*
    from public.version_sources s
   where s.version_id = any (ids)
     and nullif(current_setting('witan.person', true), '') is not null
     and (
       exists (
         select 1 from public.item_versions v
          where v.id = s.version_id and v.scope_kind = 'private' and v.writer_handle = current_setting('witan.person', true)
       )
       or exists (
         select 1 from readlog.entries e
          where e.version_id = s.version_id and e.person_handle = current_setting('witan.person', true) and e.kind <> 'listed'
       )
     )
$$;

set local check_function_bodies = on;

-- The definition of migration 0082, and with a source of the kind `request` the steward is a member of every listed scope too (REQ-SEC-070 item 5, 084 item 6).
create or replace function witan_declass_qualifying(vid text, recorded text) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  with direct as materialized (
    select distinct r.recorded_scope_id as sc
      from public.version_sources r
     where r.version_id = vid and r.kind <> 'chain'
       and exists (select 1 from public.version_sources q where q.version_id = vid and q.kind = 'request')
       and not exists (select 1 from public.scopes rs where rs.id = r.recorded_scope_id and rs.kind in ('org', 'private'))
    union
    select l.scope_id
      from public.version_listed_scopes l
     where l.version_id = vid
       and exists (select 1 from public.version_sources q where q.version_id = vid and q.kind = 'request')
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

-- "Used in" asks which versions cite this one (REQ-BRAIN-014).
create index version_citations_cited on version_citations (cited_version_id) where cited_version_id is not null;

-- Down Migration
-- For development only: titles seen in a list, and the scopes kept of them, are forgotten here.
drop index version_citations_cited;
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
set local check_function_bodies = off;
create or replace function witan_source_rows(ids text[]) returns setof version_sources language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select s.*
    from public.version_sources s
   where s.version_id = any (ids)
     and nullif(current_setting('witan.person', true), '') is not null
     and (
       exists (
         select 1 from public.item_versions v
          where v.id = s.version_id and v.scope_kind = 'private' and v.writer_handle = current_setting('witan.person', true)
       )
       or exists (
         select 1 from readlog.entries e
          where e.version_id = s.version_id and e.person_handle = current_setting('witan.person', true)
       )
     )
$$;
set local check_function_bodies = on;
drop function witan_own_listed_scopes(text[]);
drop table version_listed_scopes;
do $$ begin
  if to_regclass('readlog.entries') is not null then delete from readlog.entries where kind = 'listed'; end if;
end $$;
alter table if exists readlog.entries drop constraint if exists entries_kind_check;
alter table if exists readlog.entries add constraint entries_kind_check check (kind in ('read', 'request'));
