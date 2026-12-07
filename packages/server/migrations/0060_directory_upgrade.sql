-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-33 (slice 2c) Task 11: the progress of the one-time upgrade of an earlier release's account directory (REQ-CRYPT-129 items 4 and 7). One row, written by the
-- upgrade as the owner role and read back by a resumed run: the `action_id` chosen before the first write (carried by every key log entry of the upgrade and
-- by its audit record), the step it reached and two counts.
-- Column classes (REQ-CRYPT-013): every column M (an ID, a step name, a time, two counts). No name, handle, hash or group name is ever stored here.
-- The serving role has no privilege on this table (no grant): only the owner role, which the upgrade runs as, can read or write it.
create table directory_upgrade (
  singleton boolean primary key default true check (singleton),
  action_id text not null,
  step text not null check (step in ('sealing', 'sealed', 'cut_over')),
  started_at timestamptz not null,
  accounts int not null default 0,
  groups int not null default 0
);
comment on table directory_upgrade is 'class M: progress of the one-time directory upgrade; owner role only (BP-33 Task 11)';

-- Down Migration
drop table if exists directory_upgrade;
