-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- #63: a lookup entry carries its own revision. The cleanup of a removed credential captures it and deletes the entry only at that revision, and a
-- binding renews it (REQ-CRYPT-111 item 2). It was the row version (`xmin`), which repeats once the transaction ids wrap around. A random UUID made
-- by the database for every inserted row does not repeat, after a rolled back transaction either; `witan restore` gives the entries it keeps new ones.
-- The default is volatile, so every entry that exists gets a revision of its own here. The serving role's privileges stay as they are.
alter table builtin_lookup add column revision uuid not null default gen_random_uuid();  -- class M; a random value that says nothing about the entry

-- Down Migration
alter table builtin_lookup drop column revision;
