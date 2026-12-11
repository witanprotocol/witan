// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one maker of an `AdminActor` (plan Task 2): it sorts a request into its class before anything the request names is looked up (REQ-SEC-082 items 2
// and 3). Only the admin route wrapper calls it. An actor grants nothing by itself: `runAdminAction` reads the role and status again at commit.
import type { Pool } from "pg";
import type { Sessions } from "../auth/sessions.js";
import { isDbUnavailable } from "../db/unavailable.js";
import type { AdminAccess, AdminActor } from "./api.js";

export async function resolveAdminAccess(deps: { sessions: Pick<Sessions, "getPageOrBindingSession" | "getRecoverySession">; pool: Pick<Pool, "query"> }, cookie: string): Promise<AdminAccess> {
  try {
    const session = await deps.sessions.getPageOrBindingSession(cookie);
    if (session) {
      if (session.binding) return { kind: "binding" };
      const { rows } = await deps.pool.query<{ ok: boolean }>(
        "select (u.status = 'active' and u.is_admin) as ok from persons p join users u on u.person_id = p.id where p.person_handle = $1",
        [session.handle],
      );
      if (rows[0]?.ok !== true) return { kind: "not_admin" };
      return { kind: "admin", actor: { handle: session.handle, pageSessionId: session.id } as AdminActor };
    }
    if (await deps.sessions.getRecoverySession(cookie)) return { kind: "recovery" };
    return { kind: "signed_out" };
  } catch (e) {
    if (isDbUnavailable(e)) return { kind: "unavailable" };
    throw e;
  }
}
