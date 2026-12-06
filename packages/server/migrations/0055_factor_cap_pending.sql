-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 final review S2 (REQ-AUD-023, REQ-SEC-075 item 2): the factor cap is applied with its audit record, as the password cap is (0049). The failure that
-- reaches the cap commits the count, the disable and `factor.disable` in one transaction. When that transaction cannot commit, the attempt is answered as
-- failed and `factor_cap_pending_at` is set (class M: a time), and every later attempt on the factor counter, TOTP or recovery code, is refused without
-- being checked until a transaction that commits the disable and its record has committed.
alter table account_guard add column factor_cap_pending_at timestamptz;
create index account_guard_factor_cap on account_guard (factor_cap_pending_at) where factor_cap_pending_at is not null;

-- Down Migration
drop index account_guard_factor_cap;
alter table account_guard drop column factor_cap_pending_at;
