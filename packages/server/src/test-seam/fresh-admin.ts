// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Test-only. Compiled only with the test seam; the release image check (Task 14) forbids this file in the image.
import { unsafeMintFreshAdmin, type FreshAdmin } from "../audit/fresh-admin.js";
import type { PersonHandle } from "../directory/types.js";

/** A `FreshAdmin` for a handle with no session, freshness or admin check, for tests that exercise an admin action itself (TC-CRYPT-013 setup, TC-LEAK-081). */
export function testSeamFreshAdmin(handle: PersonHandle): FreshAdmin {
  return unsafeMintFreshAdmin({ handle, kind: "full" });
}
