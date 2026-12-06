-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-31 (REQ-SEC-080 item 4): whether the sign-in of a page session, or a later step-up in it, verified a second factor that was not held at that time.
-- A factor is held while the hold of REQ-SEC-077 item 4 records an end for it that has not passed, whatever the account's role. The server decides this at
-- the verification, from the sealed person record, and never from the client; the flag only ever goes from false to true, in the same transaction as the
-- verification. A change of the password during the hold after a recovery (REQ-SEC-080 item 4) is accepted only in a session whose flag is true.
alter table page_sessions add column factor_unheld boolean not null default false;

-- Down Migration
alter table page_sessions drop column factor_unheld;
