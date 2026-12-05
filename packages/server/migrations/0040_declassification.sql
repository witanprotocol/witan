-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 8: the declassification requirement of a proposal (REQ-WRT-037, REQ-SEC-036, REQ-SEC-037). One row per proposal and recorded scope of an
-- incompatible source (call 16 Q4): the page lists every source of that scope, removed and walked ones included, by recorded scope only; rejecting it
-- rejects the proposal. Class M (REQ-CRYPT-013): a version ID, a scope ID, a state, a handle and times; no title, content or source ID.
--
-- A proposal is ready for the stewards of its target only when `requirements_computed_at` is set and every requirement is `confirmed` (Kai PI10): a
-- proposal whose requirements were never computed is not ready, so nothing reaches a steward by an omission.
alter table proposals add column requirements_computed_at timestamptz;

create table declassifications (
  id uuid primary key default gen_random_uuid(),
  proposal_version_id text not null references proposals (version_id),
  recorded_scope_id text not null references scopes (id),
  state text not null default 'required' check (state in ('required', 'confirmed', 'rejected', 'void')),
  confirmed_by text,
  confirmed_at timestamptz,
  created_at timestamptz not null default now(),
  constraint declassifications_one_per_scope unique (proposal_version_id, recorded_scope_id),
  check ((state = 'confirmed') = (confirmed_by is not null and confirmed_at is not null))
);
create index declassifications_scope_state on declassifications (recorded_scope_id, state);

grant select, insert on declassifications to witan_app;
alter table declassifications enable row level security;
alter table declassifications force row level security;
-- The writer sees the requirements of their own proposal (the subquery runs under the item row policy); stewards of the source scope read them through
-- the approval pages of Tasks 10 and 11, which run as the owner after their own checks.
create policy declassifications_app_select on declassifications for select to witan_app using (
  exists (select 1 from item_versions v where v.id = declassifications.proposal_version_id)
);
create policy declassifications_app_insert on declassifications for insert to witan_app with check (witan_caller_wrote_version(declassifications.proposal_version_id));

-- Which of these versions are removed, as the removed-source walk needs it (REQ-SEC-059): gone from the item store, or `withheld` or `erased`. A version of a
-- scope the caller cannot read is still judged, because a removed source is checked as if it still existed. It answers only for the IDs it is given, which
-- come from the caller's own source snapshot, and returns nothing about them but whether they are removed.
create function witan_removed_versions(ids text[]) returns setof text language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select i from unnest(ids) as t(i)
   where not exists (select 1 from public.item_versions v where v.id = t.i and v.status not in ('withheld', 'erased'))
$$;
revoke all on function witan_removed_versions(text[]) from public;
grant execute on function witan_removed_versions(text[]) to witan_app;

-- The scope of the version that the caller's own version supersedes (REQ-WRT-030): a correction that was rejected or withdrawn may be proposed only to
-- its predecessor's scope. Only for a version the caller wrote in their own private scope.
create function witan_predecessor_scope(vid text) returns table (scope_id text, scope_kind text) language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select p.scope_id, p.scope_kind
    from public.item_versions v
    join public.item_versions p on p.id = v.supersedes
   where v.id = vid and v.writer_handle = current_setting('witan.person', true) and v.scope_id = current_setting('witan.own_scope', true)
$$;
revoke all on function witan_predecessor_scope(text) from public;
grant execute on function witan_predecessor_scope(text) to witan_app;

-- Requirements of every proposal that already exists, from its stored snapshot (the walk of REQ-SEC-059: direct members are always checked; a chain entry is
-- reached only through a removed member). A recorded scope is compatible with the target when it is the org scope, the target itself or the writer's own
-- private scope.
insert into declassifications (proposal_version_id, recorded_scope_id)
with recursive pend as (
  select v.id, v.scope_id as own, v.target_scope_id as target
    from item_versions v join proposals p on p.version_id = v.id
   where v.status = 'pending'
),
reach (pid, vid, sc) as (
  select p.id, s.source_version_id, s.recorded_scope_id
    from pend p join version_sources s on s.version_id = p.id and s.kind <> 'chain'
  union
  select r.pid, c.source_version_id, c.recorded_scope_id
    from reach r
    join version_sources c on c.version_id = r.pid and c.kind = 'chain' and c.via_version_id = r.vid
   where not exists (select 1 from item_versions x where x.id = r.vid and x.status not in ('withheld', 'erased'))
)
select distinct p.id, r.sc
  from pend p
  join reach r on r.pid = p.id
 where r.sc <> p.target and r.sc <> p.own
   and exists (select 1 from scopes s where s.id = r.sc and s.kind <> 'org')
on conflict do nothing;

update proposals p set requirements_computed_at = now()
 where exists (select 1 from item_versions v where v.id = p.version_id and v.status = 'pending');

-- Down Migration
drop function witan_predecessor_scope(text);
drop function witan_removed_versions(text[]);
drop table declassifications;
alter table proposals drop column requirements_computed_at;
