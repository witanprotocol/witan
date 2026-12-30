-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- The counts of the limit on tool calls (REQ-TOOL-014), written every few seconds so that a restart does not start them again (`src/mcp/limits.ts`).
-- Class M (REQ-CRYPT-013): `key` is a SHA-256 over the limit, the person handle and the client ID; it names nobody by itself. A row is deleted within
-- seconds of the end of its window, which is at most one hour.
create table tool_call_counts (
  key text primary key check (key ~ '^[0-9a-f]{64}$'),
  ends_at timestamptz not null,
  calls int not null check (calls > 0)
);
grant select, insert, update, delete on tool_call_counts to witan_app;

-- Down Migration
drop table tool_call_counts;
