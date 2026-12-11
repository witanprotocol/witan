-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 (slice 3) Task 2: the single-use admin form tokens (REQ-SEC-049, REQ-ADM-003). One row per form the admin page showed. The token itself is never
-- stored: `token_hash` is its SHA-256, as the page session tokens are. `bound` holds what the form was bound to when shown: generations and, for an account
-- whose person record does not open, the class M state shown (REQ-SEC-049 paragraph 2). It never holds a name. A row goes with its page session.
-- Column classes (REQ-CRYPT-013): every column M (a hash of a random token, an ID, a fixed kind, an identifier REQ-ADM-004 allows, generations and class M
-- state, times). No column is class S, so nothing of class S can reach `pg_statistic`.
create table admin_forms (
  token_hash bytea primary key check (octet_length(token_hash) = 32),
  page_session_id uuid not null references page_sessions (id) on delete cascade,
  kind text not null,
  object_ref text not null,
  bound jsonb not null,
  created_at timestamptz not null default now(),
  used_at timestamptz
);
create index admin_forms_session on admin_forms (page_session_id);
create index admin_forms_created on admin_forms (created_at);
comment on table admin_forms is 'class M: single-use admin form tokens, stored as SHA-256 (BP-39)';

-- The serving role inserts a form, reads it, marks it used once and removes old rows; it cannot change what a form is bound to.
grant select, insert, delete on admin_forms to witan_app;
grant update (used_at) on admin_forms to witan_app;

-- Down Migration
drop table admin_forms;
