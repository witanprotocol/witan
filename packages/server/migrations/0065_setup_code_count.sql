-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-39 (slice 3) Task 6: the count of failed setup attempts since the account's current setup code was issued (REQ-PRIN-029 item 4.3, REQ-CRYPT-111
-- item 12.2, Cass I3). Class M (REQ-CRYPT-013): a counter keyed as the other counters of the row are, by person handle or, for a name that matches no
-- account, by the guard MAC. It is raised in the statement that counts a failed setup attempt, for every subject kind, and set to 0 only in the
-- transaction of the sealed change that issues, replaces or cancels a code or completes setup; the counting window never resets it. The code, its
-- hash and its expiry live only in the sealed person record. `witan_app` already holds select, insert and update on the table (0035), which covers this
-- column; no new right. No column here is class S, so nothing of class S can reach `pg_statistic`.
alter table account_guard add column setup_failures int not null default 0 check (setup_failures >= 0);

-- Down Migration
alter table account_guard drop column setup_failures;
