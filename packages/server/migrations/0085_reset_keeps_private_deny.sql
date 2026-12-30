-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- A reset keeps a deny on `private` (REQ-PRIN-022; src/agents/registry.ts). An earlier release removed it with the other grants and only offered it again, so
-- an agent an admin had kept out of private notes got the new-agent defaults back. For every entry no admin has approved since its reset (`new`, or blocked
-- and returning to `new`) the deny goes back in force, however long ago the reset was. Every other removed grant stays removed and offered.
with moved as (
  delete from agent_grants_before_reset b using agents a
   where a.client_id = b.client_id and b.selector = 'private' and b.effect = 'deny'
     and (a.status = 'new' or (a.status = 'blocked' and a.return_status = 'new'))
  returning b.client_id, b.actions
)
insert into agent_grants (client_id, selector, actions, effect) select distinct client_id, 'private', actions, 'deny' from moved;

-- Down Migration
-- Nothing to undo: a deny only narrows, and an earlier release reads a stored deny of a `new` entry the same way.
select 1;
