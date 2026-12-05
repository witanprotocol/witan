// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";
import type { Clock } from "../clock.js";
import { isOrgAdmin } from "../directory/admin.js";
import type { Directory } from "../directory/types.js";
import type { FullPageSession } from "./actor.js";
import { adminViewerFor, type AuditViewDeps } from "./view.js";

/**
 * A live admin who verified a second factor in this page session within the freshness window (REQ-SEC-048, REQ-SEC-027). The state-changing admin
 * actions that REQ-SEC-048 lists take this type, so an action that needs a fresh sign-in cannot be called with anything less. Made only by
 * `freshAdminFor` (an import scan forbids a cast to `FreshAdmin` anywhere else, and no unchecked way to make one exists). It holds a handle and the
 * session it came from: it grants nothing by itself, and an action still checks what it needs.
 */
declare const freshAdminBrand: unique symbol;
export interface FreshAdmin {
  readonly [freshAdminBrand]: true;
  readonly handle: string;
  readonly session: FullPageSession;
  /** When the second factor was verified: the value `recheck` measures the age from, at the moment of use. */
  readonly secondFactorAt: Date;
}

/** REQ-SEC-027: a second factor verified within the last 10 minutes. */
export const FRESHNESS_WINDOW_MS = 10 * 60_000;

// A type brand stops a wrong call at compile time; this set stops a forged object at run time.
const minted = new WeakSet<object>();

function make(session: FullPageSession, secondFactorAt: Date): FreshAdmin {
  const admin = { handle: session.handle, session, secondFactorAt } as unknown as FreshAdmin;
  minted.add(admin);
  return admin;
}

/** Whether this value was made by `freshAdminFor`. */
export function isFreshAdmin(value: unknown): value is FreshAdmin {
  return typeof value === "object" && value !== null && minted.has(value);
}

/**
 * A `FreshAdmin` for a full page session, or null: the session must carry a second factor verified no more than 10 minutes ago (and not in the future),
 * and the person must be an active admin now (the live check of `adminViewerFor`). A session that carries no freshness information is not fresh. A
 * directory that cannot answer throws (fail closed).
 */
export async function freshAdminFor(deps: Pick<AuditViewDeps, "pool" | "directory"> & { clock: Pick<Clock, "now"> }, session: FullPageSession): Promise<FreshAdmin | null> {
  if ("kind" in session && session.kind !== "full") return null; // a recovery session is never a fresh admin (REQ-SEC-077)
  if (!("secondFactorAt" in session) || session.secondFactorAt === null) return null;
  const age = deps.clock.now().getTime() - session.secondFactorAt.getTime();
  if (age < 0 || age > FRESHNESS_WINDOW_MS) return null;
  return (await adminViewerFor(deps, session)) ? make(session, session.secondFactorAt) : null;
}

/** A `FreshAdmin` that is no longer one at the moment of use (REQ-SEC-048, Rex I1): its second factor is older than the window, or the person is not an active admin now. */
export class FreshAdminRefused extends Error {
  constructor(readonly reason: "expired" | "not_admin") {
    super(`fresh admin refused: ${reason}`);
  }
}

/**
 * The check an action makes at use, on the action's own transaction client, before it changes anything (fix round 1 item 11): a `FreshAdmin` is made
 * once, but the action runs later, so the age is measured again with the clock and the admin status is read again under the action's snapshot. A
 * directory that cannot answer throws. The refusal leaves the transaction to roll back.
 */
export async function recheckFreshAdmin(deps: { directory: Pick<Directory, "facts">; clock: Pick<Clock, "now"> }, admin: FreshAdmin, client: Pick<PoolClient, "query">): Promise<void> {
  if ("kind" in admin.session && admin.session.kind !== "full") throw new FreshAdminRefused("not_admin");
  const age = deps.clock.now().getTime() - admin.secondFactorAt.getTime();
  if (age < 0 || age > FRESHNESS_WINDOW_MS) throw new FreshAdminRefused("expired");
  if ((await deps.directory.facts(admin.handle as never, client)).status !== "active" || !(await isOrgAdmin(client, admin.handle))) throw new FreshAdminRefused("not_admin");
}
