-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Alpha.2 (decisions #315 and #316, Q-05): the setup counter of REQ-PRIN-029 item 4.3, apart from the password counter of REQ-SEC-062 items 1 and 3. A
-- failed attempt on the setup page counts here and never on `pw_failures`, never sets or lengthens `pw_wait_until` and never reaches the cap; a failed
-- password sign-in never counts here. `su_failures` is the number of consecutive failed setup attempts, `su_wait_until` the end of the wait that follows
-- them (the waits of REQ-SEC-062 item 1), and `su_reservation` the attempt that last counted, so that a code that verifies gives back only its own count.
-- For a real account the row is the one keyed by its person handle; for a name that leads to no account it is a row of its own, keyed by an HMAC under
-- the lookup key with the label `witan/v1/builtin-setup-guard` (REQ-CRYPT-111 item 3), which expires with the counting window as every row of kind
-- `unknown` does (`witan_guard_expire`). Class M (REQ-CRYPT-013): counters and times only. `witan_app` already holds select, insert and update on the
-- table (0035), which covers these columns; no new right.
alter table account_guard add column su_failures int not null default 0 check (su_failures >= 0);
alter table account_guard add column su_wait_until timestamptz;
alter table account_guard add column su_reservation uuid;

-- Down Migration
-- Drops only the three columns. Rows keyed by the setup label, and the `unknown-setup-overflow` row, stay behind; they are harmless: they are of kind
-- `unknown`, so they expire with the counting window, and alpha.1 never computes those keys.
alter table account_guard drop column su_reservation;
alter table account_guard drop column su_wait_until;
alter table account_guard drop column su_failures;
