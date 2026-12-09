-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 (slice 3) Task 11: the admin page's agent entries (REQ-ADM-040 to 043, REQ-AUTHZ-044, REQ-PRIN-022; Kai I4, Uma I6; #277 items 7 and 9, Q3).
-- Column classes (REQ-CRYPT-013): every column added here is class M, configuration with no names.
--   agents.ref                    the entry's reference in admin page paths: 26 random lower-case Crockford base32 characters (130 bits), no time prefix
--   agents.return_status          the status a blocked entry returns to when unblocked (REQ-AUTHZ-044 item 5); null unless blocked
--   agents.earlier_auth_method,   the method and redirect hosts before the last reset under REQ-PRIN-022, written in the same update as the reset and
--   agents.earlier_redirect_hosts cleared when the entry is approved
--   agents.reset_at               when the last reset happened; cleared at approval
--   agent_grants_before_reset     the grants the last reset removed, offered as "Give again" (REQ-ADM-041); replaced by the next reset; a row goes when
--                                 it is given again, at the next approval, after 90 days, or with the entry
-- The app role gains `insert` on `agent_grants`, only inside an admin action (the guard of 0068); its `delete` stays, for the registry reset; no `update`.
create function witan_mint_agent_ref() returns text language sql volatile set search_path = public, pg_catalog, pg_temp as $$
  select 'ag_' || string_agg(substr('0123456789abcdefghjkmnpqrstvwxyz', (get_byte(r.b, i) % 32) + 1, 1), '' order by i)
    from (select gen_random_bytes(26) as b) r, generate_series(0, 25) i
$$;

alter table agents add column ref text not null default witan_mint_agent_ref();
alter table agents add constraint agents_ref_unique unique (ref);
alter table agents add column return_status text check (return_status in ('new', 'approved'));
alter table agents add column earlier_auth_method text check (earlier_auth_method in ('none', 'private_key_jwt'));
alter table agents add column earlier_redirect_hosts text[];
alter table agents add column reset_at timestamptz;
-- A blocked entry returns to the status it had (REQ-AUTHZ-044 item 5); one blocked before this release returns to `new`, so unblocking never approves
-- (BP-39 r1 item 16).
update agents set return_status = 'new' where status = 'blocked';

create table agent_grants_before_reset (
  client_id text not null references agents (client_id) on delete cascade,
  selector text not null check (selector in ('private', 'scope', 'groups', 'org')),
  scope_id text references scopes (id) on delete cascade,
  actions text[] not null check (cardinality(actions) > 0 and actions <@ array['read', 'write_private', 'propose', 'supersede', 'reject', 'delete']::text[]),
  effect text not null check (effect in ('allow', 'deny')),
  removed_at timestamptz not null default now(),
  check ((selector = 'scope') = (scope_id is not null))
);
create index agent_grants_before_reset_client on agent_grants_before_reset (client_id);
grant select, insert, delete on agent_grants_before_reset to witan_app;

grant insert on agent_grants to witan_app;
create trigger agent_grants_admin_guard before insert or update on agent_grants for each row execute function witan_admin_action_guard();

-- Down Migration
drop trigger agent_grants_admin_guard on agent_grants;
revoke insert on agent_grants from witan_app;
drop table agent_grants_before_reset;
alter table agents drop column reset_at;
alter table agents drop column earlier_redirect_hosts;
alter table agents drop column earlier_auth_method;
alter table agents drop column return_status;
alter table agents drop constraint agents_ref_unique;
alter table agents drop column ref;
drop function witan_mint_agent_ref();
