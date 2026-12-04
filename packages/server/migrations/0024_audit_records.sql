-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The audit log (BP-27, REQ-AUD-010, 020, 022, 024). One row per record. Every column is class M (REQ-CRYPT-013, REQ-AUD-011) except `detail`, which is
-- class S: the sealed detail of REQ-AUD-013, NULL when absent and never empty.
--
-- Grants of the serving role `witan_app`: SELECT and INSERT, nothing else. It has no UPDATE, DELETE, TRUNCATE, ALTER, DROP or ownership, and the
-- row-level security of the other tables does not apply: the table holds class M only, and the role must read it for the check before every append,
-- the start gate, the admin view and the chain head. `witan_indexer` holds nothing here. A row the serving role inserts with a wrong MAC is caught by
-- verification, not by the insert (REQ-AUD-024, TC-AUD-003).
create table audit_records (
  seq bigint primary key check (seq >= 1),
  org_id text not null,
  epoch int not null check (epoch >= 1),
  -- The exact text the MAC covers (REQ-AUD-010): `YYYY-MM-DDTHH:MM:SS.sssZ`.
  time_text text not null,
  action_id text not null,
  actor_kind text not null,
  actor text not null,
  agent text not null,
  action text not null,
  -- An ordered array of [type, id, role] triples, so the order the MAC covers is exact.
  refs jsonb not null,
  attrs jsonb not null,
  counts jsonb not null,
  trace_id text not null,
  detail bytea check (detail is null or octet_length(detail) > 0),
  mac bytea not null check (octet_length(mac) = 32)
);
create index audit_records_action_id on audit_records (action_id);

revoke all on audit_records from public;
grant select, insert on audit_records to witan_app;

-- Down Migration
drop table audit_records;
