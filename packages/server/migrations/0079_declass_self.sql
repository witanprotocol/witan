-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- REQ-WRT-014 (Q-09): a source steward who confirms a declassification of their own proposal is told so on the page and recorded as `self`. The steward
-- cannot read the proposal's version row, so the one fact the page and the audit record need comes from here: whether the person of this connection may
-- confirm the requirement now (one definition, `witan_declass_may_confirm`) and is the writer of the proposal. A boolean only; no handle, title or content
-- leaves the function, and the person is always the connection's own (`witan.person`), never an argument.
create function witan_declass_self(vid text, recorded text) returns boolean language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select public.witan_declass_may_confirm(vid, recorded)
     and exists (select 1 from public.item_versions v where v.id = vid and v.writer_handle = current_setting('witan.person', true))
$$;
revoke all on function witan_declass_self(text, text) from public;
grant execute on function witan_declass_self(text, text) to witan_app;

-- Down Migration
drop function witan_declass_self(text, text);
