// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The re-enable of password sign-in (REQ-SEC-062 item 4), one core for `witan reenable` and the admin page (plan Task 8). On the caller's transaction:
// the guard row locked, the disable lifted, the counts cleared with every wait at its longest until the next successful sign-in, and the holder and every
// admin told. The caller appends `account.password_reenable` as the transaction's last statement.
import type { PoolClient } from "pg";
import type { PersonHandle } from "../directory/types.js";
import { adminHandles, notify } from "./notices.js";

/** Lifts the disable; false, with nothing written, when password sign-in of the account is not disabled. */
export async function reenablePasswordWithin(c: Pick<PoolClient, "query">, handle: PersonHandle, now: Date, actorRole: "admin" | "local_operator"): Promise<boolean> {
  await c.query("select set_config('witan.guard', '1', true)");
  const guard = await c.query<{ pw_disabled: boolean }>("select pw_disabled from account_guard where subject = $1 for update", [handle]);
  if (guard.rows[0]?.pw_disabled !== true) return false;
  await c.query(
    `update account_guard set pw_disabled = false, pw_failures = 0, pw_wait_until = null, pw_cap_reservation = null, pw_cap_at = null,
            pw_longest_wait = true, updated_at = $2
      where subject = $1`,
    [handle, now],
  );
  await notify(c, { recipients: [...new Set([handle, ...(await adminHandles(c))])], subject: handle, kind: "password_reenabled", actorRole, at: now });
  return true;
}
