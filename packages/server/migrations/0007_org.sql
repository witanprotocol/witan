-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The organisation identifier: one row, generated at first-run setup (random, not a constant), then read.
create table org (
  singleton boolean primary key default true check (singleton),
  org_id text not null
);

-- Down Migration
drop table org;
