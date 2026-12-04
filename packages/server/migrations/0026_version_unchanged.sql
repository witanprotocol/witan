-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 fix round 1, item 6 (Cass I1): a request reads under a repeatable read snapshot of the item store, while the keyring shows the present. When the
-- wrap the request looks for is gone, the request asks whether the version it read is still as it read it, outside its own snapshot (this statement runs
-- on a separate connection, read committed). Only when the row has not changed is the missing wrap an integrity alert; a version that moved on while the
-- request ran is not tampering. The answer is a boolean for the exact values the caller names; it returns nothing of the row.
create function witan_version_unchanged(vid text, in_status text, in_scope text, in_writer text, in_target text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (
    select 1 from public.item_versions v
     where v.id = vid and v.status = in_status and v.scope_id = in_scope and v.writer_handle = in_writer and v.target_scope_id is not distinct from in_target
  )
$$;
revoke all on function witan_version_unchanged(text, text, text, text, text) from public;
grant execute on function witan_version_unchanged(text, text, text, text, text) to witan_app;

-- Down Migration
drop function witan_version_unchanged(text, text, text, text, text);
