-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 fix round 1, item 11 (Sol 3): the guard counts the rows of unknown names (up to a cap) when it makes a new one; a partial index keeps that a short scan.
create index account_guard_unknown on account_guard (subject) where kind = 'unknown';

-- Down Migration
drop index account_guard_unknown;
