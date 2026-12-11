-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-62 (REQ-PRIN-034, decision #303 (2)): a client's display name has at most 200 Unicode code points. The server keeps the first 200 code points of a
-- longer client_name (src/oauth/cimd.ts). char_length counts characters, which in a UTF-8 database are code points, never bytes or UTF-16 code units.
alter table agents drop constraint agents_client_name_check;
alter table agents add constraint agents_client_name_check check (char_length(client_name) between 1 and 200);

-- Down Migration
-- A name kept under the 200 limit may be longer than 100: it is cut to its first 100 code points, as the server of 0076 kept it.
update agents set client_name = left(client_name, 100) where char_length(client_name) > 100;
alter table agents drop constraint agents_client_name_check;
alter table agents add constraint agents_client_name_check check (char_length(client_name) between 1 and 100);
