-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 fix round 1, item 12 (Sol I5, I6): the failed passkey assertions at sign-in are counted on the account's guard row, not on the sign-in attempt, so a
-- new attempt (a new password sign-in) does not start the count again. A step-up still counts on its page session. The challenge table gets the indexes
-- its owner-scoped delete and its expiry sweep use.
alter table account_guard add column assertion_failures int not null default 0, add column assertion_wait_until timestamptz;
create index webauthn_challenges_expiry on webauthn_challenges (expires_at);
create index webauthn_challenges_session on webauthn_challenges (session_id) where session_id is not null;
create index webauthn_challenges_attempt on webauthn_challenges (attempt_id) where attempt_id is not null;

-- Down Migration
drop index webauthn_challenges_attempt;
drop index webauthn_challenges_session;
drop index webauthn_challenges_expiry;
alter table account_guard drop column assertion_wait_until, drop column assertion_failures;
