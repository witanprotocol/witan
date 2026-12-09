-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 r1 item 16 (Kai M1, Remy N2): a blocked entry always knows the status it returns to (REQ-AUTHZ-044 item 5), and only a blocked entry has one.
-- An entry blocked without one (the test build's seam before this release) returns to `new`, never to `approved`: unblocking never approves.
update agents set return_status = 'new' where status = 'blocked' and return_status is null;
update agents set return_status = null where status <> 'blocked' and return_status is not null;
alter table agents add constraint agents_return_status check ((status = 'blocked') = (return_status is not null));

-- Down Migration
alter table agents drop constraint agents_return_status;
