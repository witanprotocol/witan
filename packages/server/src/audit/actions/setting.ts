// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool, PoolClient } from "pg";
import type { Clock } from "../../clock.js";
import type { Directory } from "../../directory/types.js";
import { pageActor } from "../actor.js";
import type { Audit } from "../append.js";
import { isFreshAdmin, recheckFreshAdmin, type FreshAdmin } from "../fresh-admin.js";
import { withAuditedTx } from "../tx.js";

/** The reason a change of the observation window was refused. The message is the reason and nothing else. */
export class ObservationWindowRefused extends Error {
  readonly reason: "window_out_of_range" | "window_changed";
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

/** The window in force, and a lowered value waiting to come into force with its time (REQ-SEC-072 item 3). A due lowering is applied first. */
export async function windowState(db: Pick<PoolClient, "query">): Promise<{ seconds: number; pending?: { seconds: number; at: Date } }> {
  await db.query("select public.witan_apply_observation_window()");
  const r = (await db.query<{ window_seconds: number; pending_seconds: number | null; pending_at: Date | null }>("select window_seconds, pending_seconds, pending_at from read_log_state"))
    .rows[0];
  if (!r) throw new Error("the observation window is not set");
  return { seconds: r.window_seconds, ...(r.pending_seconds !== null && r.pending_at !== null ? { pending: { seconds: r.pending_seconds, at: r.pending_at } } : {}) };
}

/**
 * Changes the window inside the caller's transaction (REQ-SEC-072 item 3). A value at least the window in force raises it at once through
 * `witan_raise_observation_window` (which lengthens a pause in force by the same amount, REQ-SEC-071 item 5, and ends a pending lowering); a smaller one
 * is stored by `witan_lower_observation_window` and comes into force once the window in force has passed, never earlier than a time already stored. The
 * caller appends `setting.observation_window` with `old` (the window in force) and `new` in the same transaction; the database refuses the commit
 * without it. A change between the read and the call (another admin) is refused with `window_changed`.
 */
export async function setWindowWithin(client: Pick<PoolClient, "query">, seconds: number): Promise<{ old: number; new: number; appliesAt: Date | null }> {
  const { seconds: inForce } = await windowState(client);
  try {
    if (seconds >= inForce) {
      const old = (await client.query<{ old: number }>("select public.witan_raise_observation_window($1::int) as old", [seconds])).rows[0]?.old as number;
      return { old, new: seconds, appliesAt: null };
    }
    const r = (await client.query<{ old_w: number; applies_at: Date }>("select old_w, applies_at from public.witan_lower_observation_window($1::int)", [seconds])).rows[0];
    return { old: r?.old_w as number, new: seconds, appliesAt: r?.applies_at as Date };
  } catch (e) {
    // SQLSTATE 22023 is the functions' refusal. The range was checked by the caller, so the window in force changed since it was read.
    if ((e as { code?: string }).code === "22023") throw new ObservationWindowRefused("window_changed");
    throw e;
  }
}

/**
 * Changes the observation window W (REQ-SEC-072 items 2 and 3, REQ-SEC-048: the actor is a `FreshAdmin`). One audited transaction: `setWindowWithin`
 * raises it at once or stores the delayed lowering, and the last statement appends `setting.observation_window` with `old` and `new` in decimal seconds.
 * A window that cannot be named in a record (the table accepts 60 seconds for tests; a record names 3600 to 86400) fails the whole action, and nothing
 * changes. The admin is checked again first, inside the transaction (`recheckFreshAdmin`): a `FreshAdmin` older than 10 minutes, or no longer an active
 * admin, is refused with `FreshAdminRefused`.
 */
export async function changeObservationWindow(deps: SettingDeps, admin: FreshAdmin, seconds: number): Promise<{ old: number; new: number; appliesAt?: Date }> {
  if (!isFreshAdmin(admin)) throw new TypeError("observation window: the actor is not a fresh admin");
  if (typeof seconds !== "number" || !Number.isInteger(seconds) || seconds < 1 || seconds > MAX_WINDOW_SECONDS) throw new ObservationWindowRefused("window_out_of_range");
  return withAuditedTx(deps.audit, deps.pool, async (client, tx) => {
    await recheckFreshAdmin(deps, admin, client);
    const r = await setWindowWithin(client, seconds);
    await tx.append({ action: "setting.observation_window", actor: pageActor(admin.session), attrs: { old: String(r.old), new: String(seconds) } });
    return { old: r.old, new: seconds, ...(r.appliesAt ? { appliesAt: r.appliesAt } : {}) };
  });
}
