// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { AppendedHead } from "./append.js";

/**
 * Pause points for the test harness (TC-AUD-001 (b) and (c), TC-AUD-002 (a)). Both are `undefined` in the release entry point: only the test seam
 * (the test build's own entry point) passes hooks to `createServer`, and the release image check (`scripts/check-release-image.sh`) fails the build when the seam's
 * routes or files are in the image. The two property names themselves are read by the append path and so are in the release code; what the check
 * guarantees is that nothing in the image can set them.
 */
export interface AuditHooks {
  /** After `seq` and the previous MAC are taken and before the insert. */
  afterSeqAssigned?: (info: { seq: number }) => Promise<void> | void;
  /** After the insert and before the caller commits. */
  afterAppend?: (head: AppendedHead) => Promise<void> | void;
}
