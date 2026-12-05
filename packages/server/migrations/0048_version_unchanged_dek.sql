-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 fix round 3, item 2 (Cass I1 rest; REQ-CRYPT-032 item 3): "the row differs in a value the wrap binds or in its data key ID". The check of 0044 now
-- also names the data key ID the request read. Still a boolean for the exact values the caller names; it returns nothing of the row.
drop function witan_version_unchanged(text, text, text, text, text);
create function witan_version_unchanged(vid text, in_status text, in_scope text, in_writer text, in_target text, in_dek text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (
    select 1 from public.item_versions v
     where v.id = vid and v.status = in_status and v.scope_id = in_scope and v.writer_handle = in_writer and v.target_scope_id is not distinct from in_target
       and v.dek_id = in_dek
  )
$$;
revoke all on function witan_version_unchanged(text, text, text, text, text, text) from public;
grant execute on function witan_version_unchanged(text, text, text, text, text, text) to witan_app;

-- Down Migration
drop function witan_version_unchanged(text, text, text, text, text, text);
create function witan_version_unchanged(vid text, in_status text, in_scope text, in_writer text, in_target text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (
    select 1 from public.item_versions v
     where v.id = vid and v.status = in_status and v.scope_id = in_scope and v.writer_handle = in_writer and v.target_scope_id is not distinct from in_target
  )
$$;
revoke all on function witan_version_unchanged(text, text, text, text, text) from public;
grant execute on function witan_version_unchanged(text, text, text, text, text) to witan_app;
