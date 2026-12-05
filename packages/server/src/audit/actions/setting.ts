// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool } from "pg";
import type { Clock } from "../../clock.js";
import type { Directory } from "../../directory/types.js";
import { pageActor } from "../actor.js";
import type { Audit } from "../append.js";
import { isFreshAdmin, recheckFreshAdmin, type FreshAdmin } from "../fresh-admin.js";
import { withAuditedTx } from "../tx.js";

/** The reason a change of the observation window was refused. The message is the reason and nothing else. */
export class ObservationWindowRefused extends Error {
  readonly reason: "window_out_of_range" | "window_lowering_not_built";
  constructor(reason: ObservationWindowRefused["reason"]) {
    super(reason);
    this.reason = reason;
  }
}

export interface SettingDeps {
  audit: Audit;
  /** The item store as the serving role: it may call the definer function and holds no UPDATE on `read_log_state`. */
  pool: Pick<Pool, "connect">;
  /** The admin is checked again inside the action's transaction (fix round 1 item 11). */
  directory: Pick<Directory, "facts">;
  clock: Pick<Clock, "now">;
}

/** The 24 hour cap of REQ-SEC-072 item 2, in seconds. */
export const MAX_WINDOW_SECONDS = 86_400;

/**
 * Raises the observation window W (REQ-SEC-072 items 2 and 3, REQ-SEC-048: the actor is a `FreshAdmin`). One audited transaction: the definer function
 * `witan_raise_observation_window` changes the setting (and lengthens a pause in force by the same amount, REQ-SEC-071 item 5), and the last statement
 * appends `setting.observation_window` with `old` and `new` in decimal seconds. Only a raise is built: a value below the window in force is refused with
 * `window_lowering_not_built` until the delayed lowering of REQ-SEC-072 item 3 exists (slice 3). A window that cannot be named in a record (the table
 * accepts 60 seconds for tests; a record names 3600 to 86400) fails the whole action, and nothing changes. The admin is checked again first, inside the
 * transaction (`recheckFreshAdmin`): a `FreshAdmin` older than 10 minutes, or no longer an active admin, is refused with `FreshAdminRefused`.
 */
export async function changeObservationWindow(deps: SettingDeps, admin: FreshAdmin, seconds: number): Promise<{ old: number; new: number }> {
  if (!isFreshAdmin(admin)) throw new TypeError("observation window: the actor is not a fresh admin");
  if (typeof seconds !== "number" || !Number.isInteger(seconds) || seconds < 1 || seconds > MAX_WINDOW_SECONDS) throw new ObservationWindowRefused("window_out_of_range");
  return withAuditedTx(deps.audit, deps.pool, async (client, tx) => {
    await recheckFreshAdmin(deps, admin, client);
    let old: number;
    try {
      old = (await client.query<{ old: number }>("select public.witan_raise_observation_window($1::int) as old", [seconds])).rows[0]?.old as number;
    } catch (e) {
      // SQLSTATE 22023 is the function's refusal. The range was checked above, so the only way here is a value below the window in force.
      if ((e as { code?: string }).code === "22023") throw new ObservationWindowRefused("window_lowering_not_built");
      throw e;
    }
    await tx.append({ action: "setting.observation_window", actor: pageActor(admin.session), attrs: { old: String(old), new: String(seconds) } });
    return { old, new: seconds };
  });
}
