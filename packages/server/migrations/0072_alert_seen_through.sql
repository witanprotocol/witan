-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- A seen mark covers the occurrences up to the time it was made (REQ-CRYPT-130 item 5; BP-39 r1, Cass I1): a later occurrence shows the alert unseen again,
-- and marking it again moves the mark forward. The serving role may move only the time of its own marks; the time comes from the database clock.
grant update (seen_at) on alert_seen to witan_app;

-- Down Migration
revoke update (seen_at) on alert_seen from witan_app;
