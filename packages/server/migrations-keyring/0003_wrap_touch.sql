-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- BP-26 Task 1 (Cass C2, C3): re-ensuring an identical wrap refreshes its created_at, so the stale-wrap sweep's age check sees it as new and a
-- conditional removal sees it as touched. The app role may update that one column and nothing else of the table. The keyring has no row-level
-- security, so the column grant is the whole privilege. Column classes (REQ-CRYPT-013): created_at is class M.
grant update (created_at) on item_data_keys to witan_app;

-- Down Migration
revoke update (created_at) on item_data_keys from witan_app;
