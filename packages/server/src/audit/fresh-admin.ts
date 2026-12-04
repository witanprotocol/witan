// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Clock } from "../clock.js";
import type { FullPageSession } from "./actor.js";
import { adminViewerFor, type AuditViewDeps } from "./view.js";

/**
 * A live admin who verified a second factor in this page session within the freshness window (REQ-SEC-048, REQ-SEC-027). The state-changing admin
 * actions that REQ-SEC-048 lists take this type, so an action that needs a fresh sign-in cannot be called with anything less. Made only here (an import
 * scan forbids a cast to `FreshAdmin` anywhere else), by `freshAdminFor`, and in the test build by `testSeamFreshAdmin` in `src/test-seam/`, which the
 * release image check forbids. It holds a handle and the session it came from: it grants nothing by itself, and an action still checks what it needs.
 */
declare const freshAdminBrand: unique symbol;
export interface FreshAdmin {
  readonly [freshAdminBrand]: true;
  readonly handle: string;
  readonly session: FullPageSession;
}

/** REQ-SEC-027: a second factor verified within the last 10 minutes. */
export const FRESHNESS_WINDOW_MS = 10 * 60_000;

// A type brand stops a wrong call at compile time; this set stops a forged object at run time.
const minted = new WeakSet<object>();

function make(session: FullPageSession): FreshAdmin {
  const admin = { handle: session.handle, session } as unknown as FreshAdmin;
  minted.add(admin);
  return admin;
}

/** Whether this value was made by `freshAdminFor` or the test seam. */
export function isFreshAdmin(value: unknown): value is FreshAdmin {
  return typeof value === "object" && value !== null && minted.has(value);
}

/**
 * A `FreshAdmin` for a full page session, or null: the session must carry a second factor verified no more than 10 minutes ago (and not in the future),
 * and the person must be an active admin now (the live check of `adminViewerFor`). A session that carries no freshness information is not fresh. A
 * directory that cannot answer throws (fail closed).
 */
export async function freshAdminFor(deps: Pick<AuditViewDeps, "pool" | "directory"> & { clock: Pick<Clock, "now"> }, session: FullPageSession): Promise<FreshAdmin | null> {
  if (!("secondFactorAt" in session) || session.secondFactorAt === null) return null;
  const age = deps.clock.now().getTime() - session.secondFactorAt.getTime();
  if (age < 0 || age > FRESHNESS_WINDOW_MS) return null;
  return (await adminViewerFor(deps, session)) ? make(session) : null;
}

/** Skips every check. Called only from `src/test-seam/fresh-admin.ts` (import scan in `test/audit/setting.test.ts`). */
export function unsafeMintFreshAdmin(session: FullPageSession): FreshAdmin {
  return make(session);
}
