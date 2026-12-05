-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Actions in progress (BP-27, REQ-AUD-020 item 5, REQ-CRYPT-053). An action whose first record is committed and whose later steps must still run (a
-- personal-data erasure, a version delete) is marked here in the transaction that carries its first record, so the server can resume it at startup,
-- before it serves a request, and every hour. Every column is class M: an action ID, a kind, the person handle the action concerns, a step number
-- and times. `subject_handle` is what the erasure sign-in block looks up (`withErasureBlock`), so it is indexed.
--
-- Grants of the serving role `witan_app`: SELECT, INSERT, and UPDATE of `step`, `state` and `updated_at` only. No DELETE: a row is never removed, it
-- ends as `complete`. `witan_indexer` holds nothing here.
create table actions_in_progress (
  action_id text primary key,
  kind text not null check (kind in ('person.erase', 'version.delete')),
  subject_handle text,
  step int not null default 0 check (step >= 0),
  state text not null check (state in ('running', 'complete')),
  started_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index actions_in_progress_subject on actions_in_progress (subject_handle) where state = 'running';
create index actions_in_progress_running on actions_in_progress (started_at) where state = 'running';

revoke all on actions_in_progress from public;
grant select, insert on actions_in_progress to witan_app;
grant update (step, state, updated_at) on actions_in_progress to witan_app;

-- Down Migration
drop table actions_in_progress;
