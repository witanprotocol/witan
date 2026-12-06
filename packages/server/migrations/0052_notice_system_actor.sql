-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 14: a notice can say the server did it (a TOTP factor disabled after too many wrong codes, REQ-SEC-075 item 2). Until now the actor role was the
-- holder, an admin or the local operator, which would have the page say that the account holder turned their own factor off.
alter table notices drop constraint notices_actor_role_check;
alter table notices add constraint notices_actor_role_check check (actor_role in ('holder', 'admin', 'local_operator', 'system'));

-- Down Migration
delete from notices where actor_role = 'system';
alter table notices drop constraint notices_actor_role_check;
alter table notices add constraint notices_actor_role_check check (actor_role in ('holder', 'admin', 'local_operator'));
