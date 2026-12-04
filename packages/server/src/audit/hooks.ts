// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { AppendedHead } from "./append.js";

/**
 * Pause points for the test harness (TC-AUD-001 (b) and (c), TC-AUD-002 (a)). Both are `undefined` in the release entry point, and a check of
 * Task 14 asserts that no hook name appears in the release bundle.
 */
export interface AuditHooks {
  /** After `seq` and the previous MAC are taken and before the insert. */
  afterSeqAssigned?: (info: { seq: number }) => Promise<void> | void;
  /** After the insert and before the caller commits. */
  afterAppend?: (head: AppendedHead) => Promise<void> | void;
}
