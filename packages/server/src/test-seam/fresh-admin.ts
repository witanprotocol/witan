// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Test-only. Compiled only with the test seam; the release image check forbids this file's name in the image.
import type { Clock } from "../clock.js";
import { freshAdminFor, type FreshAdmin } from "../audit/fresh-admin.js";
import type { AuditViewDeps } from "../audit/view.js";
import type { PersonHandle } from "../directory/types.js";

/**
 * A `FreshAdmin` for an admin the test fixture names, so the harness can perform a real audited admin action without a browser: it builds a page session
 * whose second factor was verified just now and goes through `freshAdminFor`, so the live admin check still applies and no unchecked way to make a
 * `FreshAdmin` exists. Throws when the person is not an active admin.
 */
export async function testSeamFreshAdmin(deps: Pick<AuditViewDeps, "pool" | "directory"> & { clock: Clock }, handle: PersonHandle): Promise<FreshAdmin> {
  const now = deps.clock.now();
  const admin = await freshAdminFor(deps, { id: "seam", handle, createdAt: now, secondFactorAt: now, kind: "full", factorKind: "totp", passwordLongEnough: true });
  if (!admin) throw new Error("the person is not an active admin");
  return admin;
}
